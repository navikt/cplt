//! Project ecosystem detection for `cplt init`.
//!
//! Scans a project directory for build files, config files, and dependency
//! manifests to determine which sandbox permissions the project needs.
//!
//! Architecture:
//! - Each ecosystem has a standalone detector function
//! - Detectors are registered in `DETECTORS` — adding a new one is one function + one entry
//! - Detection is pure: no I/O formatting, no side effects beyond reading files
//! - A `DetectContext` provides safe file access with size limits

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::File;
use std::path::{Path, PathBuf};

use crate::untrusted::{file_type_at, open_dir, open_dir_beneath, read_untrusted_at};

// ── Permission types ─────────────────────────────────────────────────

/// Boolean sandbox flags that can be proposed by detection.
/// Typed to prevent stringly-typed config key errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
#[non_exhaustive]
pub enum SandboxFlag {
    AllowJvmAttach,
    AllowDocker,
    AllowLifecycleScripts,
    AllowBrowser,
    AllowEnvFiles,
    AllowLocalhostAny,
    AllowGpgSigning,
    AllowTmpExec,
}

impl SandboxFlag {
    /// The config key name as it appears in .cplt.toml `[propose]` section.
    pub fn key_name(self) -> &'static str {
        match self {
            Self::AllowJvmAttach => "allow_jvm_attach",
            Self::AllowDocker => "allow_docker",
            Self::AllowLifecycleScripts => "allow_lifecycle_scripts",
            Self::AllowBrowser => "allow_browser",
            Self::AllowEnvFiles => "allow_env_files",
            Self::AllowLocalhostAny => "allow_localhost_any",
            Self::AllowGpgSigning => "allow_gpg_signing",
            Self::AllowTmpExec => "allow_tmp_exec",
        }
    }

    /// Risk warning for dangerous permissions. None means safe to suggest.
    pub fn risk_warning(self) -> Option<&'static str> {
        match self {
            Self::AllowLifecycleScripts | Self::AllowDocker | Self::AllowTmpExec => {
                crate::repo_config::propose_key_cost(self.key_name())
            }
            _ => None,
        }
    }

    /// Iterate over all variants (for lookup by key name).
    pub fn iter_all() -> impl Iterator<Item = Self> {
        [
            Self::AllowJvmAttach,
            Self::AllowDocker,
            Self::AllowLifecycleScripts,
            Self::AllowBrowser,
            Self::AllowEnvFiles,
            Self::AllowLocalhostAny,
            Self::AllowGpgSigning,
            Self::AllowTmpExec,
        ]
        .into_iter()
    }
}

/// A single config suggestion from detection.
/// Encompasses both "propose" (relaxing) and "deny" (tightening) suggestions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum Suggestion {
    /// Boolean sandbox flag to propose enabling.
    Propose(SandboxFlag),
    /// Path to allow reading.
    AllowRead(String),
    /// Path to allow writing.
    AllowWrite(String),
    /// TCP port to allow outbound.
    AllowPort(u16),
    /// Localhost port to allow.
    AllowLocalhost(u16),
    /// Cache exec subdirectory to allow.
    AllowCacheExec(String),
    /// Environment variable to deny (tightening).
    DenyEnv(String),
    /// Path to deny (tightening).
    DenyPath(String),
    /// Private domain for proxy.
    AllowPrivateDomain(String),
}

// ── Detection result types ───────────────────────────────────────────

/// Why a detector fired — structured for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signal {
    /// A file exists at this relative path.
    FileExists { path: String },
    /// A directory exists at this relative path.
    DirExists { path: String },
    /// A file contains relevant content.
    FileContains { path: String, reason: &'static str },
}

impl std::fmt::Display for Signal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Signal::FileExists { path } | Signal::DirExists { path } => write!(f, "{path}"),
            Signal::FileContains { path, reason } => write!(f, "{path} ({reason})"),
        }
    }
}

/// Result from a single ecosystem detector.
#[derive(Debug, Clone)]
pub struct Detection {
    /// Human-readable ecosystem name (e.g., "JVM (Gradle)").
    pub name: &'static str,
    /// Files/content that triggered this detection.
    pub signals: Vec<Signal>,
    /// Proposed config suggestions.
    pub suggestions: Vec<Suggestion>,
}

/// A diagnostic from a detector (e.g., unreadable file).
#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub detector: &'static str,
    pub message: String,
}

/// Output from a single detector invocation.
pub struct DetectorOutput {
    pub detection: Option<Detection>,
    pub diagnostics: Vec<Diagnostic>,
}

impl DetectorOutput {
    fn none() -> Self {
        Self {
            detection: None,
            diagnostics: Vec::new(),
        }
    }

    fn detected(detection: Detection) -> Self {
        Self {
            detection: Some(detection),
            diagnostics: Vec::new(),
        }
    }
}

/// Aggregated detection results with deduplication.
#[derive(Debug)]
pub struct DetectionReport {
    /// Individual ecosystem detections (for display/explainability).
    pub detections: Vec<Detection>,
    /// Merged, deduplicated suggestions (for TOML generation).
    pub suggestions: BTreeSet<Suggestion>,
    /// Non-fatal diagnostics from detection.
    pub diagnostics: Vec<Diagnostic>,
    /// Workspace members discovered (empty for non-monorepo projects).
    pub workspace_members: Vec<WorkspaceMember>,
    /// Maps each suggestion to the relative paths that produced it.
    /// Empty when `detect_project()` is used (no provenance tracking).
    pub provenance: BTreeMap<Suggestion, BTreeSet<String>>,
}

impl DetectionReport {
    /// Create a report from detections, suggestions, and diagnostics.
    /// Initializes workspace fields to empty (for non-monorepo use).
    pub fn new(
        detections: Vec<Detection>,
        suggestions: BTreeSet<Suggestion>,
        diagnostics: Vec<Diagnostic>,
    ) -> Self {
        Self {
            detections,
            suggestions,
            diagnostics,
            workspace_members: Vec::new(),
            provenance: BTreeMap::new(),
        }
    }
}

// ── Detection context ────────────────────────────────────────────────

/// Safe file access for detectors. Centralizes I/O policy:
/// - Only reads files relative to project root
/// - Rejects path traversal (`..`)
/// - Enforces max file size
/// - Tolerates I/O errors gracefully
///
/// The project can change while detection runs, so every access goes through
/// the descriptor opened in [`DetectContext::new`], never by name a second time.
pub struct DetectContext {
    root: PathBuf,
    /// The open root and its canonical path. `None` when it cannot be opened:
    /// nothing is found then.
    pinned: Option<(File, PathBuf)>,
}

/// Max file size to read for content scanning (256 KB).
const MAX_READ_SIZE: u64 = 256 * 1024;

/// Max root directory entries considered by [`DetectContext::root_file_names`].
const MAX_ROOT_ENTRIES: usize = 500;

impl DetectContext {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            pinned: root
                .canonicalize()
                .and_then(|canonical| Ok((open_dir(&canonical)?, canonical)))
                .ok(),
        }
    }

    /// Context for the workspace member at canonical path `relative`, opened
    /// from this root so a link swapped in for the member is not followed.
    fn member(&self, relative: &str) -> Self {
        Self {
            root: self.root.join(relative),
            pinned: self.pinned.as_ref().and_then(|(dir, canonical)| {
                let dir = open_dir_beneath(dir, Path::new(relative)).ok()?;
                Some((dir, canonical.join(relative)))
            }),
        }
    }

    /// Check if a relative path exists as a file.
    /// Rejects symlinks pointing outside the project root.
    pub fn exists(&self, relative: &str) -> bool {
        self.has_type(relative, libc::S_IFREG)
    }

    /// Check if a relative path exists as a directory.
    /// Rejects symlinks pointing outside the project root.
    pub fn dir_exists(&self, relative: &str) -> bool {
        self.has_type(relative, libc::S_IFDIR)
    }

    fn has_type(&self, relative: &str, file_type: libc::mode_t) -> bool {
        self.locate(relative)
            .is_some_and(|(dir, name)| file_type_at(&dir, &name).is_ok_and(|t| t == file_type))
    }

    /// Read file contents (limited size, best-effort).
    /// Returns None if file doesn't exist, is too large, can't be read,
    /// or resolves (via symlink) to a location outside the project root.
    pub fn read_text(&self, relative: &str) -> Option<String> {
        let (dir, name) = self.locate(relative)?;
        read_untrusted_at(&dir, name, MAX_READ_SIZE).ok().flatten()
    }

    /// Root-level file names, best-effort and unordered.
    ///
    /// For detectors that must scan files whose *names* vary between projects
    /// — a bootstrap script is `hentEnv.sh` in one repo and `get-secret.sh` in
    /// the next — so an `exists()` probe cannot find them. Capped so a
    /// pathological directory cannot stall detection.
    pub fn root_file_names(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return Vec::new();
        };
        entries
            .flatten()
            .take(MAX_ROOT_ENTRIES)
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .filter_map(|e| e.file_name().into_string().ok())
            .collect()
    }

    /// Project root path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Reject path traversal and absolute paths.
    fn is_traversal(relative: &str) -> bool {
        use std::path::Component;
        let path = Path::new(relative);
        path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir))
    }

    /// The open parent directory and the name of what `relative` resolves to,
    /// or `None` when that is outside the project root.
    ///
    /// `canonicalize` only says which in-project path a symlink leads to. That
    /// answer can be stale at once, so the path is walked again from the open
    /// root without following links: a component swapped since is refused.
    fn locate(&self, relative: &str) -> Option<(File, OsString)> {
        if Self::is_traversal(relative) {
            return None;
        }
        let (root, canonical_root) = self.pinned.as_ref()?;
        let target = canonical_root.join(relative).canonicalize().ok()?;
        #[cfg(test)]
        tests::between(tests::Gap::Resolved);
        let inside = target.strip_prefix(canonical_root).ok()?;
        let dir = open_dir_beneath(root, inside.parent()?).ok()?;
        Some((dir, inside.file_name()?.to_os_string()))
    }
}

// ── Detector registry ────────────────────────────────────────────────

/// Metadata for a registered detector.
pub struct DetectorSpec {
    /// Unique identifier (for diagnostics and filtering).
    pub id: &'static str,
    /// The detection function.
    pub detect: fn(&DetectContext) -> DetectorOutput,
}

/// All registered detectors. Adding a new ecosystem = one function + one entry here.
pub const DETECTORS: &[DetectorSpec] = &[
    DetectorSpec {
        id: "jvm",
        detect: detect_jvm,
    },
    DetectorSpec {
        id: "node",
        detect: detect_node,
    },
    DetectorSpec {
        id: "docker",
        detect: detect_docker,
    },
    DetectorSpec {
        id: "python",
        detect: detect_python,
    },
    DetectorSpec {
        id: "rust",
        detect: detect_rust,
    },
    DetectorSpec {
        id: "go",
        detect: detect_go,
    },
    DetectorSpec {
        id: "playwright",
        detect: detect_playwright,
    },
    DetectorSpec {
        id: "env_files",
        detect: detect_env_files,
    },
    DetectorSpec {
        id: "spring_boot",
        detect: detect_spring_boot,
    },
    DetectorSpec {
        id: "ktor",
        detect: detect_ktor,
    },
    DetectorSpec {
        id: "testcontainers",
        detect: detect_testcontainers,
    },
    DetectorSpec {
        id: "next_config",
        detect: detect_next_config,
    },
    DetectorSpec {
        id: "vite_config",
        detect: detect_vite_config,
    },
    DetectorSpec {
        id: "flyway",
        detect: detect_flyway,
    },
    DetectorSpec {
        id: "cypress",
        detect: detect_cypress,
    },
    DetectorSpec {
        id: "nais_bootstrap",
        detect: detect_nais_bootstrap,
    },
    DetectorSpec {
        id: "mise",
        detect: detect_mise,
    },
];

/// Run all detectors against a project directory.
pub fn detect_project(dir: &Path) -> DetectionReport {
    detect_in(&DetectContext::new(dir))
}

fn detect_in(ctx: &DetectContext) -> DetectionReport {
    let mut detections = Vec::new();
    let mut diagnostics = Vec::new();

    for spec in DETECTORS {
        let output = (spec.detect)(ctx);
        if let Some(detection) = output.detection {
            detections.push(detection);
        }
        diagnostics.extend(output.diagnostics);
    }

    let suggestions = detections
        .iter()
        .flat_map(|d| d.suggestions.iter().cloned())
        .collect::<BTreeSet<_>>();

    DetectionReport::new(detections, suggestions, diagnostics)
}

// ── Ecosystem detectors ──────────────────────────────────────────────

fn detect_jvm(ctx: &DetectContext) -> DetectorOutput {
    let gradle_files = [
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
    ];
    let maven_files = ["pom.xml"];

    let mut signals = Vec::new();
    let mut is_gradle = false;
    let mut is_maven = false;

    for file in &gradle_files {
        if ctx.exists(file) {
            signals.push(Signal::FileExists {
                path: (*file).to_string(),
            });
            is_gradle = true;
        }
    }
    for file in &maven_files {
        if ctx.exists(file) {
            signals.push(Signal::FileExists {
                path: (*file).to_string(),
            });
            is_maven = true;
        }
    }

    if !is_gradle && !is_maven {
        return DetectorOutput::none();
    }

    let mut suggestions = vec![Suggestion::Propose(SandboxFlag::AllowJvmAttach)];

    // Check for credentials/proxy config files
    if is_gradle {
        // The Gradle client reaches its daemon over loopback on an ephemeral
        // port, so a fixed allow.localhost port cannot cover it. Without this
        // every `./gradlew` fails with "Could not connect to the Gradle
        // daemon", even under --no-daemon (it still forks a single-use one).
        suggestions.push(Suggestion::Propose(SandboxFlag::AllowLocalhostAny));
        suggestions.push(Suggestion::AllowRead(
            "~/.gradle/gradle.properties".to_string(),
        ));
    }
    if is_maven {
        suggestions.push(Suggestion::AllowRead("~/.m2/settings.xml".to_string()));
    }

    // Content scan: check for mocking frameworks that need JVM attach
    if is_gradle {
        for build_file in &["build.gradle.kts", "build.gradle"] {
            if let Some(content) = ctx.read_text(build_file)
                && (content.contains("mockk") || content.contains("mockito"))
            {
                signals.push(Signal::FileContains {
                    path: (*build_file).to_string(),
                    reason: "contains mocking framework (needs JVM attach)",
                });
                break;
            }
        }
    }

    let name = if is_gradle && is_maven {
        "JVM (Gradle + Maven)"
    } else if is_gradle {
        "JVM (Gradle)"
    } else {
        "JVM (Maven)"
    };

    DetectorOutput::detected(Detection {
        name,
        signals,
        suggestions,
    })
}

fn detect_node(ctx: &DetectContext) -> DetectorOutput {
    if !ctx.exists("package.json") {
        return DetectorOutput::none();
    }

    let mut signals = vec![Signal::FileExists {
        path: "package.json".to_string(),
    }];
    let mut suggestions: Vec<Suggestion> = Vec::new();
    let mut diagnostics: Vec<Diagnostic> = Vec::new();

    // Content scan: look for dev server ports in scripts
    if let Some(content) = ctx.read_text("package.json") {
        // Check for postinstall/prepare scripts — warn but don't auto-suggest
        if content.contains("\"postinstall\"")
            || content.contains("\"prepare\"")
            || content.contains("\"preinstall\"")
        {
            signals.push(Signal::FileContains {
                path: "package.json".to_string(),
                reason: "has lifecycle scripts (postinstall/prepare)",
            });
            diagnostics.push(Diagnostic {
                detector: "node",
                message: "lifecycle scripts detected. Only add allow_lifecycle_scripts if npm install fails without it, since it runs arbitrary code".to_string(),
            });
        }

        // Detect common dev server ports from scripts
        if let Some(port) = detect_port_in_scripts(&content) {
            signals.push(Signal::FileContains {
                path: "package.json".to_string(),
                reason: "dev server detected",
            });
            suggestions.push(Suggestion::AllowLocalhost(port));
        }

        // Check for Next.js/Vite/Turbopack (localhost worker ports)
        if content.contains("\"next\"")
            || content.contains("\"vite\"")
            || content.contains("\"turbo\"")
        {
            suggestions.push(Suggestion::Propose(SandboxFlag::AllowLocalhostAny));
        }

        // If local .npmrc exists or package.json specifies a registry, suggest ~/.npmrc
        if ctx.exists(".npmrc")
            || content.contains("\"registry\"")
            || content.contains("publishConfig")
        {
            suggestions.push(Suggestion::AllowRead("~/.npmrc".to_string()));
        }

        // A project `.npmrc` that maps a whole scope to an authenticated
        // registry is the case where the grant is not optional: the install
        // returns 401 rather than degrading, because every `@scope/...`
        // dependency resolves from that host. The generic suggestion above
        // fires for a benign `.npmrc` too, so the operator cannot tell the two
        // apart — and the workaround the docs used to give (put the token in a
        // project `.npmrc` and read it from the environment) does not work with
        // pnpm at all, which is the majority package manager here (#432).
        if let Some(scope) = ctx
            .read_text(".npmrc")
            .as_deref()
            .and_then(scoped_auth_registry)
        {
            signals.push(Signal::FileContains {
                path: ".npmrc".to_string(),
                reason: "maps a scope to an authenticated registry",
            });
            diagnostics.push(Diagnostic {
                detector: "node",
                message: format!(
                    "{scope} resolves from an authenticated registry, so the token in \
                     ~/.npmrc is needed to install at all — without the grant the install \
                     fails with 401 (E401) rather than falling back. Grant it with the \
                     narrower `cplt config set allow.read \"~/.npmrc\"`, or with \
                     `cplt config set --force sandbox.allow_build_credentials true` (weakens the sandbox; personal \
                     config only), which also exposes ~/.gradle/gradle.properties and \
                     ~/.m2/settings.xml. pnpm cannot take the token from a project .npmrc, \
                     since it does not expand environment variables there."
                ),
            });
        }
    }

    DetectorOutput {
        detection: Some(Detection {
            name: "Node.js",
            signals,
            suggestions,
        }),
        diagnostics,
    }
}

fn detect_docker(ctx: &DetectContext) -> DetectorOutput {
    let docker_files = [
        "Dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    ];

    let mut signals = Vec::new();

    for file in &docker_files {
        if ctx.exists(file) {
            signals.push(Signal::FileExists {
                path: (*file).to_string(),
            });
        }
    }

    for alt in find_alternate_compose_files(ctx) {
        signals.push(Signal::FileExists { path: alt });
    }

    if signals.is_empty() {
        return DetectorOutput::none();
    }

    // The Docker socket is root on the host, so it is proposed only where the
    // project runs containers during development: a compose file, or
    // Testcontainers (proposed by its own detector). A Dockerfile alone is an
    // image built in CI, and editing it does not need the daemon.
    let has_compose = signals
        .iter()
        .any(|s| !matches!(s, Signal::FileExists { path } if path == "Dockerfile"));
    let mut suggestions = Vec::new();
    let mut diagnostics = Vec::new();
    if has_compose {
        suggestions.push(Suggestion::Propose(SandboxFlag::AllowDocker));
    } else if detect_testcontainers(ctx).detection.is_none() {
        diagnostics.push(Diagnostic {
            detector: "docker",
            message: "Dockerfile without a compose file or Testcontainers, so allow_docker is \
                      not proposed: the Docker socket is effectively root on the host. \
                      `docker build` fails inside cplt; build images outside it or in CI."
                .to_string(),
        });
    }

    // Content scan: extract port mappings from compose files. A published
    // port is a listener on this machine, so it maps to allow.localhost:
    // allow.ports is remote egress and leaves loopback denied.
    let primary_compose_files = [
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    ];

    for compose_file in &primary_compose_files {
        if let Some(content) = ctx.read_text(compose_file) {
            for port in extract_compose_ports(&content) {
                suggestions.push(Suggestion::AllowLocalhost(port));
            }
            // Follow extends.file references to find ports in referenced files
            for referenced in extract_extends_files(&content) {
                if let Some(ref_content) = ctx.read_text(&referenced) {
                    for port in extract_compose_ports(&ref_content) {
                        suggestions.push(Suggestion::AllowLocalhost(port));
                    }
                }
            }
        }
    }

    // Scan alternate compose files (docker-compose.*.yml, compose.*.yml)
    for alt_file in find_alternate_compose_files(ctx) {
        if primary_compose_files.contains(&alt_file.as_str()) {
            continue;
        }
        if let Some(content) = ctx.read_text(&alt_file) {
            for port in extract_compose_ports(&content) {
                suggestions.push(Suggestion::AllowLocalhost(port));
            }
            for referenced in extract_extends_files(&content) {
                if let Some(ref_content) = ctx.read_text(&referenced) {
                    for port in extract_compose_ports(&ref_content) {
                        suggestions.push(Suggestion::AllowLocalhost(port));
                    }
                }
            }
        }
    }

    DetectorOutput {
        detection: Some(Detection {
            name: "Docker",
            signals,
            suggestions,
        }),
        diagnostics,
    }
}

fn detect_python(ctx: &DetectContext) -> DetectorOutput {
    let python_files = [
        "pyproject.toml",
        "requirements.txt",
        "setup.py",
        "setup.cfg",
        "Pipfile",
    ];

    let mut signals = Vec::new();

    for file in &python_files {
        if ctx.exists(file) {
            signals.push(Signal::FileExists {
                path: (*file).to_string(),
            });
        }
    }

    if signals.is_empty() {
        return DetectorOutput::none();
    }

    let mut suggestions: Vec<Suggestion> = Vec::new();

    // Content scan: detect web frameworks → common ports
    let files_to_scan = ["pyproject.toml", "requirements.txt", "Pipfile"];
    for file in &files_to_scan {
        if let Some(content) = ctx.read_text(file)
            && (content.contains("django")
                || content.contains("Django")
                || content.contains("flask")
                || content.contains("Flask")
                || content.contains("fastapi")
                || content.contains("FastAPI")
                || content.contains("uvicorn"))
        {
            signals.push(Signal::FileContains {
                path: (*file).to_string(),
                reason: "contains web framework",
            });
            suggestions.push(Suggestion::AllowLocalhost(8000));
            break;
        }
    }

    DetectorOutput::detected(Detection {
        name: "Python",
        signals,
        suggestions,
    })
}

fn detect_rust(ctx: &DetectContext) -> DetectorOutput {
    if !ctx.exists("Cargo.toml") {
        return DetectorOutput::none();
    }

    // Rust projects work well with cplt defaults — minimal permissions needed
    DetectorOutput::detected(Detection {
        name: "Rust",
        signals: vec![Signal::FileExists {
            path: "Cargo.toml".to_string(),
        }],
        suggestions: Vec::new(),
    })
}

fn detect_go(ctx: &DetectContext) -> DetectorOutput {
    if !ctx.exists("go.mod") {
        return DetectorOutput::none();
    }

    let mut signals = vec![Signal::FileExists {
        path: "go.mod".to_string(),
    }];
    let mut suggestions = Vec::new();

    // `httptest.NewServer` listens on 127.0.0.1 with an ephemeral port, so a
    // fixed allow.localhost port cannot cover it; without the grant the test
    // fails with "dial tcp 127.0.0.1:<port>: connect: operation not permitted".
    if let Some(path) = find_go_httptest(ctx) {
        signals.push(Signal::FileContains {
            path,
            reason: "uses net/http/httptest, which listens on a random loopback port",
        });
        suggestions.push(Suggestion::Propose(SandboxFlag::AllowLocalhostAny));
    }

    DetectorOutput::detected(Detection {
        name: "Go",
        signals,
        suggestions,
    })
}

/// Whether Go source imports `net/http/httptest` and starts one of its test
/// servers, which listen on a random loopback port. `NewRequest` and
/// `NewRecorder` never open a socket, so they do not count.
///
/// Both halves are needed. The import alone also matches a bare
/// `"net/http/httptest"` line inside a raw-string fixture (analyzer and
/// codegen tests carry whole Go files that way), and a false positive here
/// proposes `allow_localhost_any`, which on Linux drops every Landlock TCP
/// connect rule.
// ponytail: line-based, not a Go parser. A fixture that holds both an import
// spec and a server call, or a spec inside a /* */ comment, still matches;
// use go/parser-grade tokenizing if that ever shows up in a real repository.
fn starts_httptest_server(src: &str) -> bool {
    let code = |line: &str| line.split("//").next().unwrap_or_default().to_string();
    let aliases = src.lines().filter_map(|line| {
        let code = code(line);
        let tokens: Vec<&str> = code.split_whitespace().collect();
        let (path, rest) = tokens.split_last()?;
        if *path != "\"net/http/httptest\"" && *path != "`net/http/httptest`" {
            return None;
        }
        let alias = match rest {
            [] | ["import"] => "httptest",
            [alias] | ["import", alias] => alias,
            _ => return None,
        };
        let valid = alias
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '.');
        (valid && alias != "_").then(|| alias.to_string())
    });
    let calls: Vec<String> = aliases
        .flat_map(|alias| {
            let prefix = if alias == "." {
                String::new()
            } else {
                format!("{alias}.")
            };
            ["NewServer(", "NewTLSServer(", "NewUnstartedServer("].map(|f| format!("{prefix}{f}"))
        })
        .collect();
    !calls.is_empty()
        && src
            .lines()
            .any(|line| calls.iter().any(|c| code(line).contains(c.as_str())))
}

/// Max `_test.go` files [`find_go_httptest`] reads before giving up.
const GO_TEST_SCAN_MAX_FILES: usize = 200;

/// First `_test.go` file (relative path) that imports `net/http/httptest`.
///
/// Bounded like the fallback workspace scan: [`SCAN_MAX_DEPTH`] levels,
/// [`SCAN_MAX_ENTRIES`] entries, [`GO_TEST_SCAN_MAX_FILES`] files read. Skips
/// hidden dirs, [`SCAN_SKIP_DIRS`] (vendor/ among them), `testdata` and
/// symlinks; reads go through [`DetectContext::read_text`], which keeps them
/// inside the root and under the size cap.
fn find_go_httptest(ctx: &DetectContext) -> Option<String> {
    let mut stack = vec![(PathBuf::new(), 0usize)];
    let (mut entries, mut files) = (0usize, 0usize);
    while let Some((rel, depth)) = stack.pop() {
        let Ok(dir) = std::fs::read_dir(ctx.root().join(&rel)) else {
            continue;
        };
        for entry in dir.flatten() {
            entries += 1;
            if entries > SCAN_MAX_ENTRIES {
                return None;
            }
            let Ok(ft) = entry.file_type() else { continue };
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let child = rel.join(name);
            if ft.is_dir() {
                if depth < SCAN_MAX_DEPTH
                    && !name.starts_with('.')
                    && name != "testdata"
                    && !SCAN_SKIP_DIRS.contains(&name)
                {
                    stack.push((child, depth + 1));
                }
            } else if ft.is_file() && name.ends_with("_test.go") {
                files += 1;
                if files > GO_TEST_SCAN_MAX_FILES {
                    return None;
                }
                let child = child.to_str()?.to_string();
                if ctx
                    .read_text(&child)
                    .is_some_and(|c| starts_httptest_server(&c))
                {
                    return Some(child);
                }
            }
        }
    }
    None
}

fn detect_playwright(ctx: &DetectContext) -> DetectorOutput {
    let Some(content) = ctx.read_text("package.json") else {
        return DetectorOutput::none();
    };

    if !content.contains("@playwright/test") && !content.contains("\"playwright\"") {
        return DetectorOutput::none();
    }

    DetectorOutput::detected(Detection {
        name: "Playwright",
        signals: vec![Signal::FileContains {
            path: "package.json".to_string(),
            reason: "contains Playwright dependency",
        }],
        suggestions: vec![Suggestion::AllowCacheExec("ms-playwright".to_string())],
    })
}

fn detect_env_files(ctx: &DetectContext) -> DetectorOutput {
    let example_files = [".env.example", ".env.sample", ".env.template"];

    let mut found_file = None;
    for file in &example_files {
        if ctx.exists(file) {
            found_file = Some(*file);
            break;
        }
    }

    let Some(file) = found_file else {
        return DetectorOutput::none();
    };

    let Some(content) = ctx.read_text(file) else {
        return DetectorOutput::none();
    };

    let mut deny_vars = Vec::new();
    let sensitive_patterns = [
        "SECRET",
        "KEY",
        "TOKEN",
        "PASSWORD",
        "CREDENTIAL",
        "PRIVATE",
    ];

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(var_name) = line.split('=').next() {
            let var_name = var_name.trim();
            // Only emit vars matching valid identifier pattern [A-Za-z0-9_]
            if !var_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                continue;
            }
            let var_upper = var_name.to_uppercase();
            if sensitive_patterns.iter().any(|pat| var_upper.contains(pat)) {
                deny_vars.push(var_name.to_string());
            }
        }
    }

    if deny_vars.is_empty() {
        return DetectorOutput::none();
    }

    let suggestions = deny_vars
        .iter()
        .map(|v| Suggestion::DenyEnv(v.clone()))
        .collect();

    DetectorOutput::detected(Detection {
        name: "Environment secrets",
        signals: vec![Signal::FileContains {
            path: file.to_string(),
            reason: "contains sensitive variable names",
        }],
        suggestions,
    })
}

// ── NAIS / Nav-specific detectors ────────────────────────────────────

fn detect_spring_boot(ctx: &DetectContext) -> DetectorOutput {
    // Detect Spring Boot specifically (beyond generic JVM)
    let app_file = if ctx.exists("src/main/resources/application.yml") {
        "src/main/resources/application.yml"
    } else if ctx.exists("src/main/resources/application.yaml") {
        "src/main/resources/application.yaml"
    } else {
        return DetectorOutput::none();
    };

    // Verify it's actually Spring Boot
    let (gradle_file, gradle_content) = if let Some(c) = ctx.read_text("build.gradle.kts") {
        ("build.gradle.kts", c)
    } else if let Some(c) = ctx.read_text("build.gradle") {
        ("build.gradle", c)
    } else {
        return DetectorOutput::none();
    };

    let is_spring =
        gradle_content.contains("spring-boot") || gradle_content.contains("org.springframework");

    if !is_spring {
        return DetectorOutput::none();
    }

    let mut signals = vec![Signal::FileContains {
        path: gradle_file.to_string(),
        reason: "Spring Boot project",
    }];
    let mut suggestions = vec![
        Suggestion::Propose(SandboxFlag::AllowJvmAttach),
        Suggestion::AllowLocalhost(8080),
    ];

    // Check application.yml for specific features
    let app_content = ctx.read_text(app_file);

    if let Some(content) = &app_content {
        if content.contains("flyway") {
            signals.push(Signal::FileContains {
                path: app_file.to_string(),
                reason: "Flyway migrations enabled",
            });
        }
        if content.contains("kafka") {
            signals.push(Signal::FileContains {
                path: app_file.to_string(),
                reason: "Kafka configured",
            });
        }
        if content.contains("datasource") || content.contains("postgresql") {
            signals.push(Signal::FileContains {
                path: app_file.to_string(),
                reason: "PostgreSQL datasource",
            });
            suggestions.push(Suggestion::AllowLocalhost(5432));
        }
    }

    DetectorOutput::detected(Detection {
        name: "Spring Boot",
        signals,
        suggestions,
    })
}

fn detect_ktor(ctx: &DetectContext) -> DetectorOutput {
    // Ktor uses application.conf (HOCON) instead of Spring's application.yml
    let has_app_conf = ctx.exists("src/main/resources/application.conf");

    let (gradle_file, gradle_content) = if let Some(c) = ctx.read_text("build.gradle.kts") {
        ("build.gradle.kts", c)
    } else if let Some(c) = ctx.read_text("build.gradle") {
        ("build.gradle", c)
    } else {
        return DetectorOutput::none();
    };

    let is_ktor = gradle_content.contains("ktor") || gradle_content.contains("io.ktor");

    if !is_ktor {
        return DetectorOutput::none();
    }

    let mut signals = vec![Signal::FileContains {
        path: gradle_file.to_string(),
        reason: "Ktor project",
    }];

    if has_app_conf {
        signals.push(Signal::FileExists {
            path: "src/main/resources/application.conf".to_string(),
        });
    }

    let mut suggestions = vec![
        Suggestion::Propose(SandboxFlag::AllowJvmAttach),
        Suggestion::AllowLocalhost(8080),
    ];

    // Scan gradle for test dependencies
    if gradle_content.contains("testcontainers") {
        signals.push(Signal::FileContains {
            path: gradle_file.to_string(),
            reason: "TestContainers in test dependencies",
        });
        suggestions.push(Suggestion::Propose(SandboxFlag::AllowDocker));
    }

    DetectorOutput::detected(Detection {
        name: "Ktor",
        signals,
        suggestions,
    })
}

fn detect_testcontainers(ctx: &DetectContext) -> DetectorOutput {
    // Where a Testcontainers dependency is declared, matched on its real
    // coordinates: a bare "testcontainers" also hits a comment, and this
    // proposal is the Docker socket. Gradle (a version catalog names it
    // instead of the build script), Maven, npm, Go and Python.
    fn declares(file: &str, content: &str) -> bool {
        match file {
            "package.json" => {
                content.contains("\"testcontainers\"") || content.contains("\"@testcontainers/")
            }
            "go.mod" => content
                .lines()
                .any(|l| l.contains("github.com/testcontainers/") && !l.contains("// indirect")),
            "pyproject.toml" | "requirements.txt" => content.lines().any(|l| {
                l.trim_start()
                    .trim_start_matches(['"', '\''])
                    .starts_with("testcontainers")
            }),
            _ => content.contains("org.testcontainers"),
        }
    }
    const MANIFESTS: &[&str] = &[
        "build.gradle.kts",
        "build.gradle",
        "gradle/libs.versions.toml",
        "pom.xml",
        "package.json",
        "go.mod",
        "pyproject.toml",
        "requirements.txt",
    ];
    let Some((manifest, content)) = MANIFESTS.iter().find_map(|file| {
        ctx.read_text(file)
            .filter(|c| declares(file, c))
            .map(|c| (*file, c))
    }) else {
        return DetectorOutput::none();
    };

    let mut signals = vec![Signal::FileContains {
        path: manifest.to_string(),
        reason: "TestContainers dependency",
    }];

    // Detect which containers are used
    if content.contains("testcontainers:postgresql")
        || content.contains("testcontainers.postgresql")
    {
        signals.push(Signal::FileContains {
            path: manifest.to_string(),
            reason: "PostgreSQL TestContainer",
        });
    }
    if content.contains("testcontainers:kafka") || content.contains("testcontainers.kafka") {
        signals.push(Signal::FileContains {
            path: manifest.to_string(),
            reason: "Kafka TestContainer",
        });
    }

    DetectorOutput::detected(Detection {
        name: "TestContainers",
        signals,
        suggestions: vec![
            Suggestion::Propose(SandboxFlag::AllowDocker),
            Suggestion::Propose(SandboxFlag::AllowLocalhostAny),
        ],
    })
}

fn detect_next_config(ctx: &DetectContext) -> DetectorOutput {
    let config_files = ["next.config.ts", "next.config.js", "next.config.mjs"];

    let mut found = None;
    for file in &config_files {
        if ctx.exists(file) {
            found = Some(*file);
            break;
        }
    }

    let Some(config_file) = found else {
        return DetectorOutput::none();
    };

    DetectorOutput::detected(Detection {
        name: "Next.js",
        signals: vec![Signal::FileExists {
            path: config_file.to_string(),
        }],
        suggestions: vec![
            Suggestion::Propose(SandboxFlag::AllowLocalhostAny),
            Suggestion::AllowLocalhost(3000),
        ],
    })
}

fn detect_vite_config(ctx: &DetectContext) -> DetectorOutput {
    let config_files = ["vite.config.ts", "vite.config.js", "vite.config.mjs"];

    let mut found = None;
    for file in &config_files {
        if ctx.exists(file) {
            found = Some(*file);
            break;
        }
    }

    let Some(config_file) = found else {
        return DetectorOutput::none();
    };

    DetectorOutput::detected(Detection {
        name: "Vite",
        signals: vec![Signal::FileExists {
            path: config_file.to_string(),
        }],
        suggestions: vec![
            Suggestion::Propose(SandboxFlag::AllowLocalhostAny),
            Suggestion::AllowLocalhost(5173),
        ],
    })
}

fn detect_flyway(ctx: &DetectContext) -> DetectorOutput {
    // Two common directory patterns in navikt repos
    let migration_dirs = [
        "src/main/resources/db/migration",
        "src/main/resources/db/migrations",
    ];

    let mut signals = Vec::new();

    for dir in &migration_dirs {
        if ctx.dir_exists(dir) {
            signals.push(Signal::DirExists {
                path: (*dir).to_string(),
            });
        }
    }

    if signals.is_empty() {
        return DetectorOutput::none();
    }

    DetectorOutput::detected(Detection {
        name: "Flyway",
        signals,
        // The dev database runs locally (compose or a local install).
        suggestions: vec![Suggestion::AllowLocalhost(5432)],
    })
}

fn detect_cypress(ctx: &DetectContext) -> DetectorOutput {
    let config_file = if ctx.exists("cypress.config.ts") {
        Some("cypress.config.ts")
    } else if ctx.exists("cypress.config.js") {
        Some("cypress.config.js")
    } else if ctx.exists("cypress.config.mjs") {
        Some("cypress.config.mjs")
    } else {
        None
    };
    let has_dir = ctx.dir_exists("cypress");

    if config_file.is_none() && !has_dir {
        return DetectorOutput::none();
    }

    let mut signals = Vec::new();
    if let Some(file) = config_file {
        signals.push(Signal::FileExists {
            path: file.to_string(),
        });
    }
    if has_dir {
        signals.push(Signal::DirExists {
            path: "cypress/".to_string(),
        });
    }

    DetectorOutput::detected(Detection {
        name: "Cypress",
        signals,
        // Deliberately no `allow_browser` proposal: it emits an unscoped
        // `(allow lsopen)`, and launchd starts the target outside the Seatbelt
        // profile, so it is a sandbox escape rather than a browser-session
        // grant. Users who need it set it explicitly.
        suggestions: vec![Suggestion::Propose(SandboxFlag::AllowLocalhostAny)],
    })
}

// ── Helper functions ─────────────────────────────────────────────────

// ── NAIS local bootstrap ─────────────────────────────────────────────

/// `nais` CLI invocations that mean "this repo bootstraps local development by
/// pulling secrets out of the cluster", as opposed to merely deploying to NAIS.
/// The deploy manifests alone are not this shape and must not fire the
/// detector — the `.nais/` directory is evidence, never a trigger.
const NAIS_CLI_MARKERS: &[&str] = &[
    "nais device",
    "naisdevice",
    "nais login",
    "nais auth login",
    "nais secret get",
    "nais app env",
];

/// NAV-internal DNS suffixes. These resolve into private address space, so the
/// proxy's SSRF guard refuses them unless `proxy.allow_private_domains` lists
/// them — suffix-matched, so one entry covers every host underneath.
const NAV_PRIVATE_SUFFIXES: &[&str] = &[
    "intern.nav.no",
    "intern.dev.nav.no",
    "adeo.no",
    "nav.cloud.nais.io",
];

const COMPOSE_FILES: &[&str] = &[
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
];

/// mise config that pins tools. Diagnostic only: there is nothing to grant,
/// because mise's `installs/` tree is read-only in the sandbox by design (a
/// tool dir is on `PATH`, so a write there runs on the host after the session).
/// A pinned version the host lacks therefore fails to install inside cplt with
/// "Operation not permitted", which says nothing about running it outside.
fn detect_mise(ctx: &DetectContext) -> DetectorOutput {
    const CONFIGS: &[&str] = &[
        "mise.toml",
        ".mise.toml",
        "mise.local.toml",
        ".mise.local.toml",
        ".config/mise.toml",
        ".config/mise/config.toml",
        "mise/config.toml",
        ".mise/config.toml",
    ];
    let Some(file) = CONFIGS.iter().find(|f| {
        ctx.read_text(f)
            .and_then(|c| c.parse::<toml::Table>().ok())
            .is_some_and(|t| t.contains_key("tools"))
    }) else {
        return DetectorOutput::none();
    };
    DetectorOutput {
        detection: Some(Detection {
            name: "mise",
            signals: vec![Signal::FileContains {
                path: (*file).to_string(),
                reason: "pins tool versions",
            }],
            suggestions: Vec::new(),
        }),
        diagnostics: vec![Diagnostic {
            detector: "mise",
            message: format!(
                "{file} pins tool versions. Run `mise install` in {} outside cplt before \
                 starting the agent: mise's installs directory is read-only in the sandbox \
                 by design, so a missing version fails to install inside it with \
                 \"Operation not permitted\".",
                ctx.root().display()
            ),
        }],
    }
}

/// The directory a mise diagnostic names, for `cplt doctor` to ask mise
/// whether anything is actually missing there. Parses the message
/// [`detect_mise`] formats.
pub fn mise_diagnostic_dir(diag: &Diagnostic) -> Option<PathBuf> {
    if diag.detector != "mise" {
        return None;
    }
    let rest = diag.message.split_once("`mise install` in ")?.1;
    Some(PathBuf::from(rest.split_once(" outside cplt")?.0))
}

/// Whether `mise ls --missing` reports a pinned tool missing in `dir`.
///
/// `true` whenever that cannot be told — no mise in the trusted bin dirs, an
/// untrusted config, any failure — so doctor keeps the warning rather than
/// dropping it on a guess. mise comes from [`crate::git::trusted_binary`],
/// never `PATH`, like every parent-side spawn; stdin is closed so a trust
/// prompt fails instead of hanging.
pub fn mise_reports_missing(dir: &Path) -> bool {
    let Some(mise) = crate::git::trusted_binary("mise") else {
        return true;
    };
    #[allow(clippy::disallowed_methods)] // absolute path from trusted_binary
    let out = crate::clean_env::helper_command(mise)
        .args(["ls", "--missing"])
        .current_dir(dir)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output();
    !matches!(out, Ok(o) if o.status.success() && o.stdout.trim_ascii().is_empty())
}

fn collect_nav_private(content: &str, out: &mut BTreeSet<String>) {
    for suffix in NAV_PRIVATE_SUFFIXES {
        if content.contains(suffix) {
            out.insert((*suffix).to_string());
        }
    }
}

/// Detect the documented NAV bootstrap flow: a script that checks
/// `nais device status`, pulls secrets with `nais secret get` / `nais app env`,
/// writes a `.env`, and hands it to docker-compose or the app.
///
/// That flow meets three *separate* refusals under cplt — the `.env` read, the
/// private internal hosts, and the cloud CLIs that cannot execute in the
/// sandbox — at three different moments. None of the three defaults is wrong,
/// so this detector does not weaken them: it exists so the developer is told
/// about all three at once, before collecting them one refusal at a time.
/// The one rule for "which root file drives the nais CLI": the first, in sorted
/// order, that mentions one of the CLI markers.
///
/// Two readers, one rule. The detector uses it to decide which file to raise a
/// signal for; `nais_bootstrap_driver` uses it to answer the launch summary.
/// The alternative — recovering the answer by matching the human-facing
/// `reason` text — makes an editor rewording a message drop a hint silently,
/// which is the drift #431 is about.
fn nais_driver_file(ctx: &DetectContext, names: &[String]) -> Option<String> {
    names
        .iter()
        .find(|name| {
            ctx.read_text(name)
                .is_some_and(|content| NAIS_CLI_MARKERS.iter().any(|m| content.contains(m)))
        })
        .cloned()
}

fn detect_nais_bootstrap(ctx: &DetectContext) -> DetectorOutput {
    let mut names: Vec<String> = ctx
        .root_file_names()
        .into_iter()
        .filter(|n| n.ends_with(".sh") || n.eq_ignore_ascii_case("README.md"))
        .collect();
    names.sort();

    let mut signals = Vec::new();
    let mut private_domains: BTreeSet<String> = BTreeSet::new();
    let driver = nais_driver_file(ctx, &names);
    let mut env_evidence = false;

    for name in &names {
        let Some(content) = ctx.read_text(name) else {
            continue;
        };
        if !NAIS_CLI_MARKERS.iter().any(|m| content.contains(m)) {
            continue;
        }
        collect_nav_private(&content, &mut private_domains);
        if driver.as_deref() == Some(name.as_str()) {
            signals.push(Signal::FileContains {
                path: name.clone(),
                reason: "drives the nais CLI (device status / app env / secret get)",
            });
        }
        if content.contains(".env") {
            env_evidence = true;
            signals.push(Signal::FileContains {
                path: name.clone(),
                reason: "writes a .env the app then reads back",
            });
        }
    }

    let Some(driver) = driver else {
        return DetectorOutput::none();
    };

    for file in [".env.template", ".env.example", ".env.sample"] {
        if ctx.exists(file) {
            env_evidence = true;
            signals.push(Signal::FileExists {
                path: file.to_string(),
            });
        }
    }

    if ctx
        .read_text(".gitignore")
        .is_some_and(|c| c.lines().any(|l| l.trim_start().contains(".env")))
    {
        env_evidence = true;
        signals.push(Signal::FileContains {
            path: ".gitignore".to_string(),
            reason: "ignores .env, so it is generated locally",
        });
    }

    for file in COMPOSE_FILES {
        let Some(content) = ctx.read_text(file) else {
            continue;
        };
        collect_nav_private(&content, &mut private_domains);
        if content.contains("env_file") || content.contains(".env") {
            env_evidence = true;
            signals.push(Signal::FileContains {
                path: (*file).to_string(),
                reason: "loads the generated .env",
            });
        }
    }

    // The nais CLI without a generated .env is just a deploy workflow; the
    // combined proposal only applies when both halves are present.
    if !env_evidence {
        return DetectorOutput::none();
    }

    for dir in [".nais", "nais"] {
        if ctx.dir_exists(dir) {
            signals.push(Signal::DirExists {
                path: dir.to_string(),
            });
        }
    }
    for file in ["nais.yaml", "nais.yml"] {
        if ctx.exists(file) {
            signals.push(Signal::FileExists {
                path: file.to_string(),
            });
        }
    }

    let mut suggestions = vec![Suggestion::Propose(SandboxFlag::AllowEnvFiles)];
    suggestions.extend(
        private_domains
            .iter()
            .map(|d| Suggestion::AllowPrivateDomain(d.clone())),
    );

    let domains_clause = if private_domains.is_empty() {
        "add whichever internal hosts the app reaches to proxy.allow_private_domains".to_string()
    } else {
        format!(
            "proxy.allow_private_domains = [{}]",
            private_domains
                .iter()
                .map(|d| format!("\"{d}\""))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };

    let message = format!(
        "{driver} bootstraps local development by pulling secrets with the nais CLI into a .env. \
         Three defaults stand in the way, at three different moments, and all three are deliberate: \
         (1) reading .env* is denied — set sandbox.allow_env_files = true (or pass --allow-env-files); \
         (2) NAV-internal hosts resolve into private address space and the proxy refuses them — {domains_clause}; \
         (3) gcloud/aws/az cannot execute inside the sandbox, and that stays so — run {driver} \
         outside cplt first, then start the agent on the .env it produced."
    );

    DetectorOutput {
        detection: Some(Detection {
            name: "NAIS local bootstrap",
            signals,
            suggestions,
        }),
        diagnostics: vec![Diagnostic {
            detector: "nais_bootstrap",
            message,
        }],
    }
}

/// The script that drives the NAIS local-bootstrap flow in `dir`, when that
/// detector fires there.
///
/// The launch summary asks this instead of re-deriving the shape. The `.env`
/// denial is one of the three refusals the detector exists to connect (#434),
/// and a second spelling of "is this that project" is exactly how two surfaces
/// drift apart (#431) — so there is one detector and one answer.
///
/// Cheap by construction: it reads the root `.sh`/`README.md` files and a
/// handful of named ones, and the caller only asks when it is about to print a
/// summary.
#[must_use]
pub fn nais_bootstrap_driver(dir: &Path) -> Option<String> {
    let ctx = DetectContext::new(dir);
    // The detector has to fire first: a repository with a script that mentions
    // the nais CLI but none of the rest of the flow is not the project this
    // hint is for.
    detect_nais_bootstrap(&ctx).detection?;
    let mut names: Vec<String> = ctx
        .root_file_names()
        .into_iter()
        .filter(|n| n.ends_with(".sh") || n.eq_ignore_ascii_case("README.md"))
        .collect();
    names.sort();
    nais_driver_file(&ctx, &names)
}

/// The first `@scope` a project `.npmrc` maps to an authenticated registry.
///
/// "Authenticated" is inferred from the file naming credentials for a host at
/// all — an `_authToken`/`_auth`/`username` line — so a self-hosted Nexus
/// counts the same as GitHub Packages. GitHub Packages counts without one: it
/// refuses anonymous npm installs, even of public packages, and navikt repos
/// map `@navikt` to it with the token kept in `~/.npmrc`. A scope line
/// pointing at the public npm registry does not count.
fn scoped_auth_registry(npmrc: &str) -> Option<String> {
    let lines: Vec<&str> = npmrc
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with(';') && !l.starts_with('#'))
        .collect();
    let has_credentials = lines
        .iter()
        .any(|l| l.contains("_authToken") || l.contains("_auth=") || l.contains("username="));
    lines.iter().find_map(|line| {
        let (scope, url) = line.split_once(":registry=")?;
        let scope = scope.trim();
        if !scope.starts_with('@')
            || url.contains("registry.npmjs.org")
            || !(has_credentials || is_github_packages(url))
        {
            return None;
        }
        Some(scope.to_string())
    })
}

/// Whether a registry URL's host is GitHub Packages' npm registry. The host
/// is compared exactly (ignoring case), so a path or a lookalike domain that
/// merely contains the name does not count.
fn is_github_packages(url: &str) -> bool {
    let url = url.trim();
    // npm accepts a quoted value: `@navikt:registry="https://..."`.
    let url = url
        .strip_prefix('"')
        .and_then(|u| u.strip_suffix('"'))
        .or_else(|| url.strip_prefix('\'').and_then(|u| u.strip_suffix('\'')))
        .unwrap_or(url);
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', ':']).next().unwrap_or_default();
    host.eq_ignore_ascii_case("npm.pkg.github.com")
}

/// Extract a port number from package.json scripts (best-effort).
/// Looks for patterns like `--port 3000`, `--port=3000`, `-p 8080`.
fn detect_port_in_scripts(package_json: &str) -> Option<u16> {
    // Simple heuristic: find --port followed by a number
    for pattern in ["--port ", "--port=", "-p "] {
        if let Some(idx) = package_json.find(pattern) {
            let after = &package_json[idx + pattern.len()..];
            let num_str: String = after.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(port) = num_str.parse::<u16>()
                && port > 0
            {
                return Some(port);
            }
        }
    }
    None
}

/// Extract port numbers from docker-compose port mappings.
/// Handles formats like `"8080:80"`, `"5432:5432"`, `- "3000:3000"`.
/// Max ports to extract from a single compose file (prevents noise flooding).
const MAX_COMPOSE_PORTS: usize = 20;

fn extract_compose_ports(content: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim().trim_start_matches('-').trim();
        let trimmed = trimmed.trim_matches('"').trim_matches('\'');
        // Strip protocol suffix (e.g., "/tcp", "/udp")
        let trimmed = trimmed.split('/').next().unwrap_or(trimmed);
        // Formats: "HOST:CONTAINER", "IP:HOST:CONTAINER"
        let mut parts = trimmed.splitn(3, ':');
        let first = parts.next();
        let second = parts.next();
        let third = parts.next();
        let port_str = match (first, second, third) {
            (Some(host), Some(_), None) => host,    // HOST:CONTAINER
            (Some(_), Some(host), Some(_)) => host, // IP:HOST:CONTAINER
            _ => continue,
        };
        if let Ok(port) = port_str.parse::<u16>()
            && port > 0
            && !ports.contains(&port)
        {
            ports.push(port);
            if ports.len() >= MAX_COMPOSE_PORTS {
                break;
            }
        }
    }
    ports
}

/// Extract `extends.file` references from a docker-compose file.
/// Returns relative paths to referenced compose files.
fn extract_extends_files(content: &str) -> Vec<String> {
    let mut files = Vec::new();
    let mut in_extends = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("extends:") {
            in_extends = true;
            continue;
        }
        if in_extends {
            if trimmed.starts_with("file:") {
                let value = trimmed.trim_start_matches("file:").trim();
                let value = value.trim_matches('"').trim_matches('\'');
                if !value.is_empty()
                    && !value.contains("..")
                    && !std::path::Path::new(value).is_absolute()
                {
                    files.push(value.to_string());
                }
                in_extends = false;
            } else if !trimmed.starts_with("service:") && !trimmed.is_empty() {
                in_extends = false;
            }
        }
    }

    files
}

/// Find alternate compose files matching docker-compose.*.y[a]ml / compose.*.y[a]ml.
fn find_alternate_compose_files(ctx: &DetectContext) -> Vec<String> {
    let mut files = Vec::new();
    let Ok(entries) = std::fs::read_dir(ctx.root()) else {
        return files;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let is_alt = (name_str.starts_with("docker-compose.") || name_str.starts_with("compose."))
            && (name_str.ends_with(".yml") || name_str.ends_with(".yaml"))
            && name_str != "docker-compose.yml"
            && name_str != "docker-compose.yaml"
            && name_str != "compose.yml"
            && name_str != "compose.yaml";
        if is_alt && ctx.exists(name_str) {
            files.push(name_str.to_string());
        }
    }
    files
}

/// How a workspace member was discovered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceSource {
    /// Parsed from `package.json` `"workspaces"` field.
    PackageJson,
    /// Parsed from `pnpm-workspace.yaml` `packages` field.
    PnpmWorkspace,
    /// Parsed from `Cargo.toml` `[workspace].members`.
    CargoWorkspace,
    /// Parsed from `settings.gradle(.kts)` `include(...)` calls.
    GradleSettings,
    /// Parsed from `go.work` `use` directives.
    GoWork,
    /// Found by heuristic directory scan (no workspace config).
    Fallback,
}

impl std::fmt::Display for WorkspaceSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PackageJson => write!(f, "package.json workspaces"),
            Self::PnpmWorkspace => write!(f, "pnpm-workspace.yaml"),
            Self::CargoWorkspace => write!(f, "Cargo.toml [workspace]"),
            Self::GradleSettings => write!(f, "settings.gradle"),
            Self::GoWork => write!(f, "go.work"),
            Self::Fallback => write!(f, "heuristic scan"),
        }
    }
}

/// A discovered workspace member directory.
#[derive(Debug, Clone)]
pub struct WorkspaceMember {
    /// Relative path from repo root (e.g., `apps/web`).
    pub relative_path: String,
    /// How this member was discovered.
    pub source: WorkspaceSource,
    /// Ecosystems detected in this member (filled after detection).
    pub detections: Vec<Detection>,
}

/// Directories to skip during heuristic fallback scan.
const SCAN_SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    "dist",
    "build",
    ".turbo",
    ".nx",
    "vendor",
    "__pycache__",
    ".venv",
    ".gradle",
    ".idea",
    ".vscode",
    ".next",
    "out",
    "coverage",
    ".cache",
];

/// Manifest files that indicate a project root.
const MANIFEST_FILES: &[&str] = &[
    "package.json",
    "Cargo.toml",
    "build.gradle",
    "build.gradle.kts",
    "go.mod",
    "pyproject.toml",
];

/// Max depth for heuristic fallback scan.
const SCAN_MAX_DEPTH: usize = 4;

/// Max directory entries to visit during fallback scan.
const SCAN_MAX_ENTRIES: usize = 10_000;

/// Max file size for workspace config files (512 KiB — same as DetectContext).
const WORKSPACE_MAX_FILE_SIZE: usize = 512 * 1024;

/// Discover workspace members from explicit workspace configuration files.
///
/// Checks for workspace definitions in this order:
/// 1. `pnpm-workspace.yaml` (pnpm)
/// 2. `package.json` workspaces (npm/yarn/bun)
/// 3. `Cargo.toml` `[workspace]` (Rust)
/// 4. `settings.gradle(.kts)` (Gradle/JVM)
/// 5. `go.work` (Go)
///
/// Returns discovered members and any diagnostics. Members use canonical relative
/// paths and are deduplicated. Paths outside the repo root are rejected with a diagnostic.
pub fn discover_workspace_members(root: &Path) -> (Vec<WorkspaceMember>, Vec<Diagnostic>) {
    let mut members = Vec::new();
    let mut diagnostics = Vec::new();

    // Try each workspace format — they can coexist (e.g., pnpm + turbo)
    parse_pnpm_workspace(root, &mut members, &mut diagnostics);
    parse_package_json_workspaces(root, &mut members, &mut diagnostics);
    parse_cargo_workspace(root, &mut members, &mut diagnostics);
    parse_gradle_settings(root, &mut members, &mut diagnostics);
    parse_go_work(root, &mut members, &mut diagnostics);

    // Deduplicate by relative path (all paths are canonical from try_add_member)
    let mut seen = BTreeSet::new();
    members.retain(|m| seen.insert(m.relative_path.clone()));

    (members, diagnostics)
}

/// Validate and add a workspace member path. Rejects traversal, absolute paths,
/// symlinks escaping root, and the root directory itself.
fn try_add_member(
    root: &Path,
    relative: &str,
    source: WorkspaceSource,
    members: &mut Vec<WorkspaceMember>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    // Reject traversal and absolute paths
    if DetectContext::is_traversal(relative) {
        diagnostics.push(Diagnostic {
            detector: "workspace",
            message: format!(
                "Skipped workspace member {relative:?}, path traversal or absolute path"
            ),
        });
        return;
    }

    // Skip root itself (`.` or empty)
    let trimmed = relative.trim_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return;
    }

    let abs_path = root.join(trimmed);

    // Must be a directory
    if !abs_path.is_dir() {
        return;
    }

    // Canonicalize and verify within root.
    // Use canonical relative path for consistent dedup with scan_dir_recursive.
    let Ok(canonical) = abs_path.canonicalize() else {
        return;
    };
    let Ok(root_canonical) = root.canonicalize() else {
        return;
    };
    if !canonical.starts_with(&root_canonical) {
        diagnostics.push(Diagnostic {
            detector: "workspace",
            message: format!(
                "Skipped workspace member {relative:?}, it resolves outside the repository root"
            ),
        });
        return;
    }
    let Ok(canonical_relative) = canonical.strip_prefix(&root_canonical) else {
        return;
    };
    let Some(canonical_rel_str) = canonical_relative.to_str() else {
        return;
    };

    members.push(WorkspaceMember {
        relative_path: canonical_rel_str.to_string(),
        source,
        detections: Vec::new(),
    });
}

/// Expand a simple glob pattern with a single `*` wildcard.
/// Only supports patterns like `packages/*` — one trailing `*` matching
/// direct subdirectories. Returns matching directory names.
fn expand_simple_glob(root: &Path, pattern: &str) -> Vec<String> {
    // Skip negation patterns (pnpm `!` prefix)
    if pattern.starts_with('!') {
        return Vec::new();
    }

    let pattern = pattern.trim_matches('/');

    // If no wildcard, treat as literal path
    if !pattern.contains('*') {
        return vec![pattern.to_string()];
    }

    // Only support trailing `/*` (one level) — e.g., `packages/*`
    // For `**` or mid-pattern wildcards, fall back to literal sans wildcard
    if !pattern.ends_with("/*") && !pattern.ends_with("\\*") {
        // Unsupported pattern — skip
        return Vec::new();
    }

    let prefix = &pattern[..pattern.len() - 2]; // strip `/*`

    // Reject traversal in prefix
    if DetectContext::is_traversal(prefix) {
        return Vec::new();
    }

    let dir = root.join(prefix);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };

    let mut results = Vec::new();
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|ft| ft.is_dir())
            && let Some(name) = entry.file_name().to_str()
        {
            // Skip hidden directories
            if !name.starts_with('.') {
                results.push(format!("{prefix}/{name}"));
            }
        }
    }
    results
}

// ── Workspace parsers ────────────────────────────────────────────────

/// Workspace manifests are agent-writable: no symlink, FIFO or oversize file.
fn read_workspace_file(path: &Path) -> Option<String> {
    crate::untrusted::read_untrusted(path, WORKSPACE_MAX_FILE_SIZE as u64)
        .ok()
        .flatten()
}

/// Parse `pnpm-workspace.yaml` for workspace members.
fn parse_pnpm_workspace(
    root: &Path,
    members: &mut Vec<WorkspaceMember>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let path = root.join("pnpm-workspace.yaml");
    let Some(content) = read_workspace_file(&path) else {
        return;
    };

    // Simple YAML parsing — look for `packages:` array.
    // We don't pull in a YAML dependency; the format is simple enough.
    let mut in_packages = false;
    for line in content.lines() {
        let trimmed = line.trim();

        // Skip YAML comments
        if trimmed.starts_with('#') {
            continue;
        }

        if trimmed == "packages:" {
            in_packages = true;
            continue;
        }
        if in_packages {
            // End of array: non-indented, non-dash, non-empty, non-comment line
            if !trimmed.starts_with('-') && !trimmed.is_empty() {
                break;
            }
            if let Some(pattern) = trimmed.strip_prefix('-') {
                // Strip inline comments (e.g., `- 'apps/*' # comment`)
                let pattern = pattern.split('#').next().unwrap_or("").trim();
                let pattern = pattern.trim_matches(|c| c == '\'' || c == '"');
                if pattern.is_empty() || pattern.starts_with('!') {
                    continue;
                }
                for expanded in expand_simple_glob(root, pattern) {
                    try_add_member(
                        root,
                        &expanded,
                        WorkspaceSource::PnpmWorkspace,
                        members,
                        diagnostics,
                    );
                }
            }
        }
    }
}

/// Parse `package.json` `"workspaces"` field for workspace members.
/// Handles both array form and Yarn Classic object form `{packages: [...]}`.
fn parse_package_json_workspaces(
    root: &Path,
    members: &mut Vec<WorkspaceMember>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let path = root.join("package.json");
    let Some(content) = read_workspace_file(&path) else {
        return;
    };

    let json: serde_json::Value = match serde_json::from_str(&content) {
        Ok(v) => v,
        Err(_) => return,
    };

    // Try array form first: { "workspaces": ["packages/*"] }
    // Then Yarn Classic object form: { "workspaces": { "packages": ["..."] } }
    let patterns: Vec<&str> = if let Some(arr) = json.get("workspaces").and_then(|w| w.as_array()) {
        arr.iter().filter_map(|v| v.as_str()).collect()
    } else if let Some(arr) = json
        .get("workspaces")
        .and_then(|w| w.get("packages"))
        .and_then(|p| p.as_array())
    {
        arr.iter().filter_map(|v| v.as_str()).collect()
    } else {
        return;
    };

    for pattern in patterns {
        for expanded in expand_simple_glob(root, pattern) {
            try_add_member(
                root,
                &expanded,
                WorkspaceSource::PackageJson,
                members,
                diagnostics,
            );
        }
    }
}

/// Parse `Cargo.toml` `[workspace].members` and `[workspace].exclude`.
fn parse_cargo_workspace(
    root: &Path,
    members: &mut Vec<WorkspaceMember>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let path = root.join("Cargo.toml");
    let Some(content) = read_workspace_file(&path) else {
        return;
    };

    let table: toml::Table = match content.parse() {
        Ok(v) => v,
        Err(_) => return,
    };

    let Some(workspace) = table.get("workspace") else {
        return;
    };

    // Collect exclude patterns for filtering
    let excludes: BTreeSet<String> = workspace
        .get("exclude")
        .and_then(|e| e.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.trim_matches('/').to_string())
                .collect()
        })
        .unwrap_or_default();

    let Some(member_patterns) = workspace.get("members").and_then(|m| m.as_array()) else {
        return;
    };

    for pattern in member_patterns {
        let Some(pattern) = pattern.as_str() else {
            continue;
        };
        for expanded in expand_simple_glob(root, pattern) {
            if !excludes.contains(&expanded) {
                try_add_member(
                    root,
                    &expanded,
                    WorkspaceSource::CargoWorkspace,
                    members,
                    diagnostics,
                );
            }
        }
    }
}

/// Parse `settings.gradle` or `settings.gradle.kts` for `include(...)` calls.
/// Converts Gradle colon-separated paths (`:services:api`) to filesystem paths (`services/api`).
fn parse_gradle_settings(
    root: &Path,
    members: &mut Vec<WorkspaceMember>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let content = if let Some(c) = read_workspace_file(&root.join("settings.gradle.kts")) {
        c
    } else if let Some(c) = read_workspace_file(&root.join("settings.gradle")) {
        c
    } else {
        return;
    };

    // Match both: include("app", "lib") and include 'app', 'lib'
    // Also: include(":services:api") → services/api
    for line in content.lines() {
        let trimmed = line.trim();

        // Skip comments
        if trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }

        // Match `include(...)` or `include '...'` or `include "..."`
        let args = if let Some(rest) = trimmed.strip_prefix("include(") {
            rest.trim_end_matches(')')
        } else if let Some(rest) = trimmed.strip_prefix("include ") {
            rest
        } else {
            continue;
        };

        // Extract quoted strings from the arguments
        for part in args.split(',') {
            let part = part
                .trim()
                .trim_matches(|c: char| c == '\'' || c == '"' || c.is_whitespace());
            if part.is_empty() {
                continue;
            }

            // Convert Gradle colon path to filesystem path:
            // ":services:api" → "services/api"
            // "app" → "app"
            let fs_path = part.trim_start_matches(':').replace(':', "/");
            try_add_member(
                root,
                &fs_path,
                WorkspaceSource::GradleSettings,
                members,
                diagnostics,
            );
        }
    }
}

/// Parse `go.work` for `use` directives.
fn parse_go_work(
    root: &Path,
    members: &mut Vec<WorkspaceMember>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let path = root.join("go.work");
    let Some(content) = read_workspace_file(&path) else {
        return;
    };

    let mut in_block = false;
    for line in content.lines() {
        let trimmed = line.trim();

        // Skip comments and empty lines
        if trimmed.starts_with("//") || trimmed.is_empty() {
            continue;
        }

        // Block form: use ( ... )
        if trimmed == "use (" {
            in_block = true;
            continue;
        }
        if in_block && trimmed == ")" {
            in_block = false;
            continue;
        }

        let use_path = if in_block {
            trimmed
        } else if let Some(rest) = trimmed.strip_prefix("use ") {
            rest.trim()
        } else {
            continue;
        };

        // Strip leading `./`
        let relative = use_path.strip_prefix("./").unwrap_or(use_path);
        try_add_member(
            root,
            relative,
            WorkspaceSource::GoWork,
            members,
            diagnostics,
        );
    }
}

// ── Heuristic fallback scan ──────────────────────────────────────────

/// Bounded directory scan for subprojects when no workspace config is found.
/// Walks up to [`SCAN_MAX_DEPTH`] levels, skipping known non-project directories,
/// and looks for manifest files that indicate a project root.
pub fn scan_for_subprojects(root: &Path) -> (Vec<WorkspaceMember>, Vec<Diagnostic>) {
    let mut members = Vec::new();
    let mut diagnostics = Vec::new();
    let mut entry_count: usize = 0;
    let mut limit_hit = false;

    let Ok(root_canonical) = root.canonicalize() else {
        return (members, diagnostics);
    };

    scan_dir_recursive(
        root,
        &root_canonical,
        0,
        &mut members,
        &mut entry_count,
        &mut limit_hit,
    );

    if limit_hit {
        diagnostics.push(Diagnostic {
            detector: "workspace",
            message: format!(
                "Heuristic scan stopped after {SCAN_MAX_ENTRIES} entries; \
                 some subprojects may not have been detected"
            ),
        });
    }

    (members, diagnostics)
}

fn scan_dir_recursive(
    dir: &Path,
    root_canonical: &Path,
    depth: usize,
    members: &mut Vec<WorkspaceMember>,
    entry_count: &mut usize,
    limit_hit: &mut bool,
) {
    if depth > SCAN_MAX_DEPTH || *limit_hit {
        return;
    }

    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        *entry_count += 1;
        if *entry_count > SCAN_MAX_ENTRIES {
            *limit_hit = true;
            return;
        }

        // Only process directories (don't follow symlinks)
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }

        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };

        // Skip hidden dirs and known non-project dirs
        if name_str.starts_with('.') || SCAN_SKIP_DIRS.contains(&name_str) {
            continue;
        }

        let subdir = entry.path();

        // Check if this directory contains a manifest file
        let has_manifest = MANIFEST_FILES
            .iter()
            .any(|manifest| subdir.join(manifest).is_file());

        if has_manifest {
            // Verify it's within root (no symlink escape)
            if let Ok(canonical) = subdir.canonicalize()
                && canonical.starts_with(root_canonical)
                && let Ok(relative) = canonical.strip_prefix(root_canonical)
                && let Some(rel_str) = relative.to_str()
            {
                members.push(WorkspaceMember {
                    relative_path: rel_str.to_string(),
                    source: WorkspaceSource::Fallback,
                    detections: Vec::new(),
                });
            }
        }

        // Continue scanning deeper
        scan_dir_recursive(
            &subdir,
            root_canonical,
            depth + 1,
            members,
            entry_count,
            limit_hit,
        );
    }
}

// ── Recursive (monorepo-aware) detection ─────────────────────────────

/// Run all detectors against a project directory and its workspace members.
///
/// This is the monorepo-aware version of [`detect_project`]. It:
/// 1. Detects ecosystems at the repo root
/// 2. Discovers workspace members (explicit configs, or heuristic fallback)
/// 3. Runs all detectors on each member subdirectory
/// 4. Merges suggestions with provenance tracking
pub fn detect_project_recursive(root: &Path) -> DetectionReport {
    // Step 1: root-level detection
    let ctx = DetectContext::new(root);
    let mut report = detect_in(&ctx);

    // Step 2: discover workspace members
    let (mut members, ws_diagnostics) = discover_workspace_members(root);
    report.diagnostics.extend(ws_diagnostics);

    // If no explicit workspace config found, try heuristic scan
    if members.is_empty() {
        let (fallback_members, fb_diagnostics) = scan_for_subprojects(root);
        members = fallback_members;
        report.diagnostics.extend(fb_diagnostics);
    }

    #[cfg(test)]
    tests::between(tests::Gap::MembersFound);

    // Step 3: run detectors on each member
    let mut provenance: BTreeMap<Suggestion, BTreeSet<String>> = BTreeMap::new();

    // Record root-level provenance
    for suggestion in &report.suggestions {
        provenance
            .entry(suggestion.clone())
            .or_default()
            .insert(".".to_string());
    }

    for member in &mut members {
        let member_report = detect_in(&ctx.member(&member.relative_path));

        // Record per-member provenance
        for suggestion in &member_report.suggestions {
            provenance
                .entry(suggestion.clone())
                .or_default()
                .insert(member.relative_path.clone());
        }

        // Merge suggestions and detections
        report.suggestions.extend(member_report.suggestions);
        member.detections = member_report.detections;
        report.diagnostics.extend(member_report.diagnostics);
    }

    // Diagnostics are per directory, the proposal is merged: a root compose
    // file proposes the socket that a member's bare Dockerfile says was left
    // out. Drop that claim once it is false, and repeats of the same line.
    if report
        .suggestions
        .contains(&Suggestion::Propose(SandboxFlag::AllowDocker))
    {
        report.diagnostics.retain(|d| d.detector != "docker");
    }
    let mut seen = BTreeSet::new();
    report
        .diagnostics
        .retain(|d| seen.insert((d.detector, d.message.clone())));

    report.workspace_members = members;
    report.provenance = provenance;
    report
}

// ══════════════════════════════════════════════════════════════════════

/// Suggestions specific to personal/global config (~/.config/cplt/config.toml).
/// These map to `[sandbox]` and `[allow]` keys in the global config file.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum GlobalSuggestion {
    /// `sandbox.allow_cache_exec += [...]`
    CacheExec(String),
    /// `sandbox.allow_gpg_signing = true`
    GpgSigning,
    /// `allow.read += [...]`
    AllowRead(String),
    /// `sandbox.agent = "..."`
    SetAgent(String),
}

/// Result of a global (machine-level) detection.
#[derive(Debug, Clone)]
pub struct GlobalDetection {
    pub name: &'static str,
    pub reason: String,
    pub suggestions: Vec<GlobalSuggestion>,
}

/// Full report from global machine scanning.
#[derive(Debug)]
pub struct GlobalDetectionReport {
    pub detections: Vec<GlobalDetection>,
}

/// Scan the user's home directory and environment for tool configurations
/// that need personal config settings. Only detects tools commonly used
/// by Nav developers.
pub fn detect_global(home: &Path) -> GlobalDetectionReport {
    let mut detections = Vec::new();

    // Playwright browser cache
    if let Some(d) = detect_global_playwright(home) {
        detections.push(d);
    }

    // Cypress Electron cache
    if let Some(d) = detect_global_cypress(home) {
        detections.push(d);
    }

    // GPG signing configuration
    if let Some(d) = detect_global_gpg(home) {
        detections.push(d);
    }

    // Gradle credentials (private registry access)
    if let Some(d) = detect_global_gradle_credentials(home) {
        detections.push(d);
    }

    // npm credentials (private registry access)
    if let Some(d) = detect_global_npmrc(home) {
        detections.push(d);
    }

    // Maven credentials (private registry access)
    if let Some(d) = detect_global_m2_settings(home) {
        detections.push(d);
    }

    // Preferred agent from PATH
    if let Some(d) = detect_global_agent() {
        detections.push(d);
    }

    GlobalDetectionReport { detections }
}

fn detect_global_playwright(home: &Path) -> Option<GlobalDetection> {
    // Playwright installs browsers to ~/Library/Caches/ms-playwright/ (macOS)
    // or ~/.cache/ms-playwright/ (Linux)
    let mac_path = home.join("Library/Caches/ms-playwright");
    let linux_path = home.join(".cache/ms-playwright");
    if !mac_path.is_dir() && !linux_path.is_dir() {
        return None;
    }
    Some(GlobalDetection {
        name: "Playwright browsers",
        reason: "ms-playwright cache directory exists".to_string(),
        suggestions: vec![GlobalSuggestion::CacheExec("ms-playwright".to_string())],
    })
}

fn detect_global_cypress(home: &Path) -> Option<GlobalDetection> {
    // Only the path the cache-exec grant covers. On Linux that is `~/.cache`
    // whatever XDG_CACHE_HOME says, so a relocated cache is not suggested.
    let cache_path = if cfg!(target_os = "macos") {
        home.join("Library/Caches/Cypress")
    } else {
        home.join(".cache/Cypress")
    };
    if !cache_path.is_dir() {
        return None;
    }
    Some(GlobalDetection {
        name: "Cypress",
        reason: "Cypress cache directory exists".to_string(),
        suggestions: vec![GlobalSuggestion::CacheExec("Cypress".to_string())],
    })
}

fn detect_global_gpg(home: &Path) -> Option<GlobalDetection> {
    // GPG signing requires sandbox access to gpg-agent socket and keyring
    if !home.join(".gnupg").is_dir() {
        return None;
    }
    // Enhance reason with git config info when available
    // Global config on purpose (the user's signing preference), so it runs in
    // the process cwd rather than a project directory.
    let git_signing = crate::git::output(Path::new("."), &["config", "--global", "commit.gpgsign"])
        .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "true");

    let reason = if git_signing {
        "~/.gnupg/ exists and git commit.gpgsign=true"
    } else {
        "~/.gnupg/ exists (GPG keyring present)"
    };
    Some(GlobalDetection {
        name: "GPG signing",
        reason: reason.to_string(),
        suggestions: vec![GlobalSuggestion::GpgSigning],
    })
}

fn detect_global_gradle_credentials(home: &Path) -> Option<GlobalDetection> {
    // ~/.gradle/gradle.properties is denied by default (may contain Nexus passwords).
    // If it exists and contains repository credentials, suggest allowing read access.
    let props_path = home.join(".gradle/gradle.properties");
    if !props_path.is_file() {
        return None;
    }
    // Check if it actually contains credential-like entries
    let content = std::fs::read_to_string(&props_path).ok()?;
    // `githubUser`/`githubPassword` is the spelling GitHub Packages uses, and
    // it is what 94 `build.gradle.kts` files across `navikt` read out of this
    // file — none of which say "repository", "nexus" or "artifactory" anywhere.
    // Missing it meant those projects got no proposal at all and the developer
    // saw only a build failure (#432). `gpr.*` is the other common spelling.
    const CREDENTIAL_MARKERS: &[&str] = &[
        "repository",
        "nexus",
        "artifactory",
        "githubuser",
        "githubpassword",
        "gpr.user",
        "gpr.key",
        "gpr.token",
    ];
    let has_registry = content.lines().any(|line| {
        // A commented-out entry is not a credential this session needs — and a
        // proposal raised for one asks the operator to widen the sandbox for
        // nothing, which is how proposals stop being read.
        let line = line.trim_start();
        if line.starts_with('#') || line.starts_with('!') {
            return false;
        }
        let lower = line.to_lowercase();
        CREDENTIAL_MARKERS.iter().any(|m| lower.contains(m))
    });
    if !has_registry {
        return None;
    }
    Some(GlobalDetection {
        name: "Gradle registry credentials",
        reason: "~/.gradle/gradle.properties contains repository or registry credentials"
            .to_string(),
        suggestions: vec![GlobalSuggestion::AllowRead(
            "~/.gradle/gradle.properties".to_string(),
        )],
    })
}

fn detect_global_npmrc(home: &Path) -> Option<GlobalDetection> {
    // ~/.npmrc is denied by default (may contain authentication tokens).
    // If it exists and contains registry configurations/tokens, suggest allowing read access.
    let npmrc_path = home.join(".npmrc");
    if !npmrc_path.is_file() {
        return None;
    }
    let content = std::fs::read_to_string(&npmrc_path).ok()?;
    let has_registry = content.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.starts_with('#')
            && (trimmed.contains("registry") || trimmed.contains("_authToken"))
    });
    if !has_registry {
        return None;
    }
    Some(GlobalDetection {
        name: "npm registry credentials",
        reason: "~/.npmrc contains registry or token configuration".to_string(),
        suggestions: vec![GlobalSuggestion::AllowRead("~/.npmrc".to_string())],
    })
}

fn detect_global_m2_settings(home: &Path) -> Option<GlobalDetection> {
    // ~/.m2/settings.xml is denied by default (may contain repository server credentials).
    // If it exists and contains custom servers/profiles, suggest allowing read access.
    let settings_path = home.join(".m2/settings.xml");
    if !settings_path.is_file() {
        return None;
    }
    let content = std::fs::read_to_string(&settings_path).ok()?;
    let has_registry = content.contains("<server>")
        || content.contains("<mirror>")
        || content.contains("<repository>");
    if !has_registry {
        return None;
    }
    Some(GlobalDetection {
        name: "Maven repository settings",
        reason: "~/.m2/settings.xml contains repository server configurations".to_string(),
        suggestions: vec![GlobalSuggestion::AllowRead(
            "~/.m2/settings.xml".to_string(),
        )],
    })
}

fn detect_global_agent() -> Option<GlobalDetection> {
    detect_agent_in_path(&std::env::var_os("PATH").unwrap_or_default())
}

/// Candidates come from `Agent::ALL`, so init never suggests an agent the next
/// launch rejects. Shell is not an agent. Any of an agent's binary names counts.
fn detect_agent_in_path(path_var: &std::ffi::OsStr) -> Option<GlobalDetection> {
    let found: Vec<&str> = crate::agent::Agent::ALL
        .iter()
        .filter(|a| **a != crate::agent::Agent::Shell)
        .filter(|a| a.binary_names().iter().any(|b| which_exists(b, path_var)))
        .map(crate::agent::Agent::binary_name)
        .collect();

    // Only suggest if exactly one agent is found (clear default)
    // or if a non-copilot agent is the only one (copilot is already the default)
    if found.len() == 1 && found[0] != "copilot" {
        return Some(GlobalDetection {
            name: "Default agent",
            reason: format!("{} found in PATH", found[0]),
            suggestions: vec![GlobalSuggestion::SetAgent(found[0].to_string())],
        });
    }

    None
}

fn which_exists(binary: &str, path_var: &std::ffi::OsStr) -> bool {
    std::env::split_paths(path_var).any(|dir| dir.join(binary).is_file())
}

// ── Tests ────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn suggested_agent_with_only(bins: &[&str]) -> Option<String> {
        let dir = tempfile::tempdir().unwrap();
        for b in bins {
            fs::write(dir.path().join(b), "").unwrap();
        }
        match detect_agent_in_path(dir.path().as_os_str())?
            .suggestions
            .pop()?
        {
            GlobalSuggestion::SetAgent(a) => Some(a),
            _ => None,
        }
    }

    #[test]
    fn global_agent_never_suggests_unsupported_aider() {
        assert_eq!(suggested_agent_with_only(&["aider"]), None);
    }

    #[test]
    fn global_agent_suggestions_parse_and_include_pi() {
        assert_eq!(suggested_agent_with_only(&["pi"]).as_deref(), Some("pi"));
        for a in crate::agent::Agent::ALL {
            if *a == crate::agent::Agent::Shell || *a == crate::agent::Agent::Copilot {
                continue;
            }
            let got = suggested_agent_with_only(&[a.binary_name()]).expect("suggested");
            assert_eq!(got.parse::<crate::agent::Agent>().unwrap(), *a);
        }
        assert_eq!(suggested_agent_with_only(&["shell"]), None);
    }

    /// Agent-planted workspace manifests and project files: no hang, no
    /// symlink read, size capped before reading.
    #[test]
    fn workspace_and_read_text_refuse_fifo_symlink_and_huge() {
        use crate::untrusted::tests::{bounded, mkfifo};
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        mkfifo(&root.join("pnpm-workspace.yaml"));
        mkfifo(&root.join("package.json"));
        mkfifo(&root.join("go.mod"));
        let r = root.clone();
        let (members, _) = bounded(move || discover_workspace_members(&r));
        assert!(members.is_empty());
        let r = root.clone();
        assert!(bounded(move || DetectContext::new(&r).read_text("go.mod")).is_none());

        let e = tempfile::tempdir().unwrap();
        let root = e.path().canonicalize().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(root.join("app")).unwrap();
        fs::write(outside.path().join("ws"), "packages:\n  - app\n").unwrap();
        std::os::unix::fs::symlink(outside.path().join("ws"), root.join("pnpm-workspace.yaml"))
            .unwrap();
        assert!(
            discover_workspace_members(&root).0.is_empty(),
            "read through symlink"
        );

        fs::remove_file(root.join("pnpm-workspace.yaml")).unwrap();
        let mut big = "packages:\n  - app\n".to_string();
        big.push_str(&"#".repeat(WORKSPACE_MAX_FILE_SIZE));
        fs::write(root.join("pnpm-workspace.yaml"), big).unwrap();
        assert!(
            discover_workspace_members(&root).0.is_empty(),
            "oversize read"
        );
    }

    fn setup_dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    /// Shaped like `navikt/familie-ba-sak`: a bash script that gates on
    /// `nais device status`, pulls a secret, writes `.env`, and a compose file
    /// that reads it back.
    fn write_nais_bootstrap_repo(root: &Path) {
        fs::write(
            root.join("hentEnv.sh"),
            "#!/bin/bash\n\
             if [[ \"$(nais device status)\" != *\"Connected\"* ]]; then exit 1; fi\n\
             APP_ENV=$(nais app env myapp -e dev-gcp -t teamfamilie -o json)\n\
             nais secret get azure-myapp --with-values -o json > /dev/null\n\
             printf '%s' \"$UTDATA\" > .env\n",
        )
        .unwrap();
        fs::write(root.join(".gitignore"), "/target\n/.env\n").unwrap();
        fs::write(
            root.join("docker-compose.yaml"),
            "services:\n  texas:\n    env_file: .env\n    environment:\n      URL: https://myapp.intern.dev.nav.no\n",
        )
        .unwrap();
        fs::create_dir_all(root.join(".nais")).unwrap();
        fs::write(root.join("pom.xml"), "<project/>").unwrap();
    }

    fn nais_detection(report: &DetectionReport) -> Option<&Detection> {
        report
            .detections
            .iter()
            .find(|d| d.name == "NAIS local bootstrap")
    }

    #[test]
    fn nais_bootstrap_fires_on_a_navikt_shaped_repo() {
        let dir = setup_dir();
        write_nais_bootstrap_repo(dir.path());
        let report = detect_project(dir.path());
        let d = nais_detection(&report).expect("NAIS bootstrap must be detected");

        // Every piece of evidence is named, not just the first one.
        let signals: Vec<String> = d.signals.iter().map(ToString::to_string).collect();
        let joined = signals.join(" | ");
        for expected in ["hentEnv.sh", ".gitignore", "docker-compose.yaml", ".nais"] {
            assert!(
                joined.contains(expected),
                "missing signal {expected} in {joined}"
            );
        }

        // One proposal covering every applicable remedy.
        assert!(
            d.suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowEnvFiles))
        );
        assert!(
            d.suggestions.contains(&Suggestion::AllowPrivateDomain(
                "intern.dev.nav.no".to_string()
            )),
            "the internal host seen in compose must be proposed"
        );

        // ...and one message naming all three refusals, including the one that
        // has no config remedy at all.
        let diag = report
            .diagnostics
            .iter()
            .find(|d| d.detector == "nais_bootstrap")
            .expect("the combined explanation must be emitted once");
        for piece in [
            "allow_env_files",
            "allow_private_domains",
            "gcloud",
            "hentEnv.sh",
        ] {
            assert!(
                diag.message.contains(piece),
                "diagnostic must mention {piece}: {}",
                diag.message
            );
        }
        assert_eq!(
            report
                .diagnostics
                .iter()
                .filter(|d| d.detector == "nais_bootstrap")
                .count(),
            1,
            "say it once, not three times"
        );
    }

    #[test]
    fn nais_bootstrap_ignores_ordinary_projects() {
        let dir = setup_dir();
        fs::write(dir.path().join("package.json"), "{\"name\":\"app\"}").unwrap();
        fs::write(dir.path().join(".gitignore"), ".env\n").unwrap();
        fs::write(
            dir.path().join("docker-compose.yml"),
            "services:\n  db:\n    env_file: .env\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("setup.sh"),
            "#!/bin/sh\ncp .env.example .env\n",
        )
        .unwrap();
        let report = detect_project(dir.path());
        assert!(
            nais_detection(&report).is_none(),
            "a .env-using project without the nais CLI is not this flow"
        );
    }

    #[test]
    fn nais_deploy_only_repo_does_not_fire() {
        let dir = setup_dir();
        fs::create_dir_all(dir.path().join(".nais")).unwrap();
        fs::write(
            dir.path().join("README.md"),
            "Deployed to NAIS. Run `nais login` to inspect the cluster.\n",
        )
        .unwrap();
        fs::write(dir.path().join("build.gradle.kts"), "plugins {}").unwrap();
        let report = detect_project(dir.path());
        assert!(
            nais_detection(&report).is_none(),
            "nais CLI without a generated .env is a deploy workflow, not a bootstrap"
        );
    }

    // ── DetectContext tests ──────────────────────────────────────────

    #[test]
    fn context_rejects_traversal() {
        let dir = setup_dir();
        let ctx = DetectContext::new(dir.path());
        assert!(!ctx.exists("../etc/passwd"));
        assert!(ctx.read_text("../../secret").is_none());
        assert!(!ctx.dir_exists("../.."));
    }

    #[test]
    fn context_rejects_absolute_paths() {
        let dir = setup_dir();
        let ctx = DetectContext::new(dir.path());
        assert!(!ctx.exists("/etc/passwd"));
        assert!(ctx.read_text("/etc/hosts").is_none());
        assert!(!ctx.dir_exists("/tmp"));
    }

    #[cfg(unix)]
    #[test]
    fn context_rejects_symlink_escape() {
        let dir = setup_dir();
        // Create a symlink pointing outside the project
        let link_path = dir.path().join("escape.txt");
        std::os::unix::fs::symlink("/etc/hosts", &link_path).unwrap();
        let ctx = DetectContext::new(dir.path());
        assert!(
            !ctx.exists("escape.txt"),
            "symlink outside root should be rejected"
        );
        assert!(
            ctx.read_text("escape.txt").is_none(),
            "should not read through symlink"
        );
    }

    /// Where a test can change the project while detection runs.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(super) enum Gap {
        /// A path is resolved but not opened yet.
        Resolved,
        /// Workspace members are listed but not scanned yet.
        MembersFound,
    }

    type Change = (Gap, Box<dyn FnOnce()>);

    thread_local! {
        static CHANGE: std::cell::RefCell<Option<Change>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn between(gap: Gap) {
        let due = CHANGE.with_borrow_mut(|c| c.take_if(|(at, _)| *at == gap));
        if let Some((_, change)) = due {
            change();
        }
    }

    /// Run `f` with `change` applied once, at the first `gap` it reaches.
    fn changed_at<T>(gap: Gap, change: impl FnOnce() + 'static, f: impl FnOnce() -> T) -> T {
        CHANGE.set(Some((gap, Box::new(change))));
        let out = f();
        assert!(CHANGE.take().is_none(), "never reached {gap:?}");
        out
    }

    /// Replace `path` with a link to `target`, keeping the original beside it.
    fn swap_for_link(path: PathBuf, target: PathBuf) -> impl FnOnce() {
        move || {
            fs::rename(&path, path.with_extension("orig")).unwrap();
            std::os::unix::fs::symlink(target, path).unwrap();
        }
    }

    /// A project and an outside directory with the same names in both.
    fn twin_dirs() -> (tempfile::TempDir, tempfile::TempDir) {
        let (project, outside) = (setup_dir(), setup_dir());
        for (dir, text) in [(&project, "inside"), (&outside, "outside")] {
            fs::create_dir_all(dir.path().join("sub/deep")).unwrap();
            fs::write(dir.path().join("sub/file"), text).unwrap();
        }
        (project, outside)
    }

    /// Reads and checks do not follow a link swapped in after the path was
    /// resolved, whether it replaces the entry or a directory above it.
    #[test]
    fn context_refuses_link_swapped_in_after_resolving() {
        type Probe = fn(&DetectContext) -> bool;
        let probes: [(&str, &str, Probe); 3] = [
            ("read_text", "sub/file", |c| {
                c.read_text("sub/file").is_some()
            }),
            ("exists", "sub/file", |c| c.exists("sub/file")),
            ("dir_exists", "sub/deep", |c| c.dir_exists("sub/deep")),
        ];
        for (what, entry, probe) in probes {
            for swapped in [entry, "sub"] {
                let (project, outside) = twin_dirs();
                let ctx = DetectContext::new(project.path());
                assert!(probe(&ctx), "{what} before the swap");
                let swap =
                    swap_for_link(project.path().join(swapped), outside.path().join(swapped));
                assert!(
                    !changed_at(Gap::Resolved, swap, || probe(&ctx)),
                    "{what} followed {swapped}"
                );
            }
        }
    }

    /// A FIFO swapped in after the path was resolved neither blocks nor reads.
    #[test]
    fn context_refuses_fifo_swapped_in_after_resolving() {
        use crate::untrusted::tests::{bounded, mkfifo};
        let (project, _outside) = twin_dirs();
        let file = project.path().join("sub/file");
        let ctx = DetectContext::new(project.path());
        let swap = move || {
            fs::remove_file(&file).unwrap();
            mkfifo(&file);
        };
        let read = bounded(move || changed_at(Gap::Resolved, swap, || ctx.read_text("sub/file")));
        assert_eq!(read, None);
    }

    /// `..` and absolute paths are refused even when they stay in the project.
    #[test]
    fn context_refuses_traversal_that_stays_inside() {
        let (project, _outside) = twin_dirs();
        let ctx = DetectContext::new(&project.path().canonicalize().unwrap());
        assert!(ctx.exists("sub/file"));
        assert!(!ctx.exists("sub/../sub/file"));
        assert!(!ctx.exists(ctx.root().join("sub/file").to_str().unwrap()));
    }

    /// The root is opened once: replacing it does not redirect later reads.
    #[test]
    fn context_keeps_the_root_it_opened() {
        let (project, outside) = twin_dirs();
        let ctx = DetectContext::new(&project.path().join("sub"));
        assert_eq!(ctx.read_text("file").as_deref(), Some("inside"));
        swap_for_link(project.path().join("sub"), outside.path().join("sub"))();
        assert_eq!(ctx.read_text("file"), None);
    }

    /// A member directory replaced after discovery is not scanned.
    #[test]
    fn recursive_detection_refuses_member_swapped_after_discovery() {
        let (project, outside) = (setup_dir(), setup_dir());
        fs::create_dir(project.path().join("app")).unwrap();
        fs::write(
            project.path().join("package.json"),
            r#"{"workspaces":["app"]}"#,
        )
        .unwrap();
        fs::write(outside.path().join(".env.example"), "OUTSIDE_TOKEN=x\n").unwrap();
        let swap = swap_for_link(project.path().join("app"), outside.path().to_path_buf());
        let report = changed_at(Gap::MembersFound, swap, || {
            detect_project_recursive(project.path())
        });
        assert_eq!(report.workspace_members.len(), 1);
        assert!(report.suggestions.is_empty(), "{:?}", report.suggestions);
    }

    #[test]
    fn alternate_compose_link_outside_project_is_ignored() {
        let (project, outside) = (setup_dir(), setup_dir());
        let target = outside.path().join("compose.dev.yml");
        fs::write(&target, "services: {}\n").unwrap();
        std::os::unix::fs::symlink(&target, project.path().join("compose.dev.yml")).unwrap();
        let ctx = DetectContext::new(project.path());
        assert!(find_alternate_compose_files(&ctx).is_empty());
    }

    /// Absolute, relative and chained links, and a linked directory, all work
    /// as long as they end inside the project.
    #[test]
    fn context_follows_every_kind_of_link_within_project() {
        use std::os::unix::fs::symlink;
        let (project, _outside) = twin_dirs();
        let root = project.path();
        symlink("sub/file", root.join("relative")).unwrap();
        symlink(root.join("sub/file"), root.join("absolute")).unwrap();
        symlink("relative", root.join("chained")).unwrap();
        symlink("../file", root.join("sub/deep/up")).unwrap();
        symlink("sub", root.join("dir")).unwrap();
        let ctx = DetectContext::new(root);
        for path in ["relative", "absolute", "chained", "dir/file", "sub/deep/up"] {
            assert!(ctx.exists(path), "{path}");
            assert_eq!(ctx.read_text(path).as_deref(), Some("inside"), "{path}");
        }
        assert!(ctx.dir_exists("dir"));
        assert!(ctx.dir_exists("dir/deep"));
    }

    #[cfg(unix)]
    #[test]
    fn context_allows_symlink_within_project() {
        let dir = setup_dir();
        fs::write(dir.path().join("real.txt"), "content").unwrap();
        let link_path = dir.path().join("link.txt");
        std::os::unix::fs::symlink(dir.path().join("real.txt"), &link_path).unwrap();
        let ctx = DetectContext::new(dir.path());
        assert!(ctx.exists("link.txt"), "symlink within root should work");
        assert_eq!(ctx.read_text("link.txt").unwrap(), "content");
    }

    #[test]
    fn context_reads_small_file() {
        let dir = setup_dir();
        fs::write(dir.path().join("test.txt"), "hello").unwrap();
        let ctx = DetectContext::new(dir.path());
        assert!(ctx.exists("test.txt"));
        assert_eq!(ctx.read_text("test.txt"), Some("hello".to_string()));
    }

    #[test]
    fn context_skips_large_file() {
        let dir = setup_dir();
        let big = vec![b'x'; (MAX_READ_SIZE + 1) as usize];
        fs::write(dir.path().join("big.txt"), &big).unwrap();
        let ctx = DetectContext::new(dir.path());
        assert!(ctx.exists("big.txt"));
        assert!(ctx.read_text("big.txt").is_none());
    }

    #[test]
    fn context_missing_file() {
        let dir = setup_dir();
        let ctx = DetectContext::new(dir.path());
        assert!(!ctx.exists("nope.txt"));
        assert!(ctx.read_text("nope.txt").is_none());
    }

    // ── JVM detector ─────────────────────────────────────────────────

    #[test]
    fn jvm_detects_gradle() {
        let dir = setup_dir();
        fs::write(dir.path().join("build.gradle.kts"), "plugins { }").unwrap();
        let report = detect_project(dir.path());
        let jvm = report.detections.iter().find(|d| d.name.contains("Gradle"));
        assert!(jvm.is_some());
        assert!(
            report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowJvmAttach))
        );
    }

    #[test]
    fn jvm_gradle_proposes_localhost_any_for_the_daemon() {
        // The Gradle client talks to its daemon over loopback on an ephemeral
        // port; without the grant `./gradlew test` fails with "Could not
        // connect to the Gradle daemon", also under --no-daemon.
        let dir = setup_dir();
        fs::write(dir.path().join("settings.gradle.kts"), "").unwrap();
        let report = detect_project(dir.path());
        assert!(
            report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowLocalhostAny))
        );
    }

    #[test]
    fn jvm_maven_does_not_propose_localhost_any() {
        let dir = setup_dir();
        fs::write(dir.path().join("pom.xml"), "<project/>").unwrap();
        let report = detect_project(dir.path());
        assert!(
            !report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowLocalhostAny))
        );
    }

    #[test]
    fn jvm_detects_maven() {
        let dir = setup_dir();
        fs::write(dir.path().join("pom.xml"), "<project/>").unwrap();
        let report = detect_project(dir.path());
        let jvm = report.detections.iter().find(|d| d.name.contains("Maven"));
        assert!(jvm.is_some());
    }

    #[test]
    fn jvm_detects_mockk_signal() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("build.gradle.kts"),
            r#"dependencies { testImplementation("io.mockk:mockk:1.13") }"#,
        )
        .unwrap();
        let report = detect_project(dir.path());
        let jvm = report
            .detections
            .iter()
            .find(|d| d.name.contains("JVM"))
            .unwrap();
        assert!(jvm.signals.iter().any(
            |s| matches!(s, Signal::FileContains { reason, .. } if reason.contains("mocking"))
        ));
    }

    #[test]
    fn jvm_not_detected_without_files() {
        let dir = setup_dir();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().all(|d| !d.name.contains("JVM")));
    }

    // ── Node detector ────────────────────────────────────────────────

    #[test]
    fn node_detects_package_json() {
        let dir = setup_dir();
        fs::write(dir.path().join("package.json"), r#"{"name":"test"}"#).unwrap();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().any(|d| d.name == "Node.js"));
    }

    #[test]
    fn node_detects_port_in_scripts() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"dev":"next dev --port 4000"}}"#,
        )
        .unwrap();
        let report = detect_project(dir.path());
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(4000))
        );
    }

    #[test]
    fn node_detects_lifecycle_scripts_as_warning() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"postinstall":"patch-package"}}"#,
        )
        .unwrap();
        let report = detect_project(dir.path());
        // Should NOT auto-suggest (dangerous), but should warn via diagnostic
        assert!(
            !report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowLifecycleScripts))
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.message.contains("lifecycle scripts")),
            "should emit a diagnostic warning"
        );
    }

    #[test]
    fn node_detects_vite_localhost_any() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"vite":"^5.0"}}"#,
        )
        .unwrap();
        let report = detect_project(dir.path());
        assert!(
            report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowLocalhostAny))
        );
    }

    // ── Docker detector ──────────────────────────────────────────────

    /// A Dockerfile alone is an image CI builds. Proposing the socket for it
    /// asked every such repo to grant root on the host for nothing, so it
    /// gets a diagnostic that says why `docker build` fails instead.
    #[test]
    fn docker_bare_dockerfile_is_not_proposed() {
        let dir = setup_dir();
        fs::write(dir.path().join("Dockerfile"), "FROM node:20").unwrap();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().any(|d| d.name == "Docker"));
        assert!(
            !report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowDocker))
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.detector == "docker" && d.message.contains("allow_docker")),
            "{:?}",
            report.diagnostics
        );
    }

    #[test]
    fn docker_compose_file_is_proposed() {
        for compose in [
            "compose.yaml",
            "docker-compose.yml",
            "docker-compose.dev.yml",
        ] {
            let dir = setup_dir();
            fs::write(dir.path().join("Dockerfile"), "FROM node:20").unwrap();
            fs::write(dir.path().join(compose), "services: {}\n").unwrap();
            let report = detect_project(dir.path());
            assert!(
                report
                    .suggestions
                    .contains(&Suggestion::Propose(SandboxFlag::AllowDocker)),
                "{compose}"
            );
            assert!(
                !report.diagnostics.iter().any(|d| d.detector == "docker"),
                "{compose}"
            );
        }
    }

    /// The name alone is not a dependency: a comment, an indirect Go module
    /// or a longer package name must not propose the socket.
    #[test]
    fn testcontainers_needs_real_coordinates() {
        for (file, content) in [
            ("pom.xml", "<!-- we tried testcontainers once -->"),
            ("package.json", "{\"name\":\"not-testcontainers-here\"}"),
            (
                "go.mod",
                "require github.com/testcontainers/testcontainers-go v0.33.0 // indirect",
            ),
            ("requirements.txt", "# testcontainers later\nrequests\n"),
        ] {
            let dir = setup_dir();
            fs::write(dir.path().join(file), content).unwrap();
            let report = detect_project(dir.path());
            assert!(
                !report.detections.iter().any(|d| d.name == "TestContainers"),
                "{file}"
            );
        }
        for (file, content) in [
            ("requirements.txt", "testcontainers[postgres]==4.8\n"),
            (
                "pyproject.toml",
                "dependencies = [\n  \"testcontainers>=4\",\n]\n",
            ),
            (
                "package.json",
                "{\"devDependencies\":{\"testcontainers\":\"^10\"}}",
            ),
        ] {
            let dir = setup_dir();
            fs::write(dir.path().join(file), content).unwrap();
            let report = detect_project(dir.path());
            assert!(
                report.detections.iter().any(|d| d.name == "TestContainers"),
                "{file}"
            );
        }
    }

    /// Per-directory diagnostics against a merged proposal: a root compose
    /// file proposes the socket, so a member's bare Dockerfile must not say
    /// it was left out. Several bare Dockerfiles say it once.
    #[test]
    fn docker_diagnostic_follows_the_merged_proposal() {
        let dir = setup_dir();
        for app in ["apps/web", "apps/api"] {
            fs::create_dir_all(dir.path().join(app)).unwrap();
            fs::write(dir.path().join(app).join("Dockerfile"), "FROM node:20").unwrap();
            fs::write(dir.path().join(app).join("package.json"), "{}").unwrap();
        }
        let docker_diags = |r: &DetectionReport| {
            r.diagnostics
                .iter()
                .filter(|d| d.detector == "docker")
                .count()
        };
        assert_eq!(docker_diags(&detect_project_recursive(dir.path())), 1);

        fs::write(dir.path().join("compose.yaml"), "services: {}\n").unwrap();
        let report = detect_project_recursive(dir.path());
        assert!(
            report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowDocker))
        );
        assert_eq!(docker_diags(&report), 0);
    }

    /// A repo with only `docker-compose.dev.yml` used to return before the
    /// alternates were looked at, so it was not detected at all.
    #[test]
    fn docker_alternate_compose_only_is_proposed() {
        let dir = setup_dir();
        fs::write(dir.path().join("docker-compose.dev.yml"), "services: {}\n").unwrap();
        let report = detect_project(dir.path());
        assert!(
            report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowDocker))
        );
    }

    /// Testcontainers needs the daemon wherever it is declared, and a repo
    /// that has it must not also be told allow_docker was left out.
    #[test]
    fn docker_testcontainers_in_any_manifest_is_proposed() {
        for (file, content) in [
            ("pom.xml", "<groupId>org.testcontainers</groupId>"),
            (
                "package.json",
                "{\"devDependencies\":{\"@testcontainers/postgresql\":\"^10\"}}",
            ),
            (
                "go.mod",
                "require github.com/testcontainers/testcontainers-go v0.33.0",
            ),
            (
                "gradle/libs.versions.toml",
                "[libraries]\ntc = { module = \"org.testcontainers:postgresql\" }",
            ),
        ] {
            let dir = setup_dir();
            fs::write(dir.path().join("Dockerfile"), "FROM node:20").unwrap();
            fs::create_dir_all(dir.path().join("gradle")).unwrap();
            fs::write(dir.path().join(file), content).unwrap();
            let report = detect_project(dir.path());
            assert!(
                report.detections.iter().any(|d| d.name == "TestContainers"),
                "{file}"
            );
            assert!(
                report
                    .suggestions
                    .contains(&Suggestion::Propose(SandboxFlag::AllowDocker)),
                "{file}"
            );
            assert!(
                !report.diagnostics.iter().any(|d| d.detector == "docker"),
                "{file}"
            );
        }
    }

    #[test]
    fn docker_extracts_compose_ports() {
        let dir = setup_dir();
        let compose = r#"
services:
  db:
    ports:
      - "5432:5432"
  web:
    ports:
      - "8080:80"
"#;
        fs::write(dir.path().join("docker-compose.yml"), compose).unwrap();
        let report = detect_project(dir.path());
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(5432))
        );
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(8080))
        );
        // A published compose port is a listener on this machine. allow.ports
        // opens that port to every remote host and still leaves loopback shut.
        assert!(
            !report
                .suggestions
                .iter()
                .any(|s| matches!(s, Suggestion::AllowPort(_)))
        );
    }

    // ── Python detector ──────────────────────────────────────────────

    #[test]
    fn python_detects_requirements() {
        let dir = setup_dir();
        fs::write(dir.path().join("requirements.txt"), "requests==2.31\n").unwrap();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().any(|d| d.name == "Python"));
    }

    #[test]
    fn python_detects_web_framework() {
        let dir = setup_dir();
        fs::write(dir.path().join("requirements.txt"), "fastapi\nuvicorn\n").unwrap();
        let report = detect_project(dir.path());
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(8000))
        );
    }

    // ── Rust detector ────────────────────────────────────────────────

    #[test]
    fn rust_detects_cargo_toml() {
        let dir = setup_dir();
        fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"test\"").unwrap();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().any(|d| d.name == "Rust"));
    }

    // ── Go detector ──────────────────────────────────────────────────

    #[test]
    fn go_detects_go_mod() {
        let dir = setup_dir();
        fs::write(dir.path().join("go.mod"), "module example.com/test").unwrap();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().any(|d| d.name == "Go"));
    }

    fn go_localhost_any(dir: &Path) -> bool {
        detect_project(dir)
            .suggestions
            .contains(&Suggestion::Propose(SandboxFlag::AllowLocalhostAny))
    }

    #[test]
    fn go_httptest_proposes_localhost_any() {
        let dir = setup_dir();
        fs::write(dir.path().join("go.mod"), "module example.com/test").unwrap();
        fs::create_dir_all(dir.path().join("internal/api")).unwrap();
        fs::write(
            dir.path().join("internal/api/api_test.go"),
            "package api\n\nimport (\n\t\"net/http/httptest\"\n\t\"testing\"\n)\n\nfunc TestAPI(t *testing.T) {\n\ts := httptest.NewServer(nil)\n\tdefer s.Close()\n}\n",
        )
        .unwrap();
        assert!(go_localhost_any(dir.path()));
    }

    #[test]
    fn go_httptest_server_forms() {
        let server = "\nfunc TestX(t *testing.T) { s := httptest.NewServer(h) }";
        for imports in [
            "import \"net/http/httptest\"",
            "import `net/http/httptest`",
            "import (\n\t\"testing\"\n\t\"net/http/httptest\" // servers\n)",
        ] {
            let src = format!("{imports}{server}");
            assert!(starts_httptest_server(&src), "{src}");
        }
        assert!(starts_httptest_server(
            "import ht \"net/http/httptest\"\nvar s = ht.NewTLSServer(h)"
        ));
        assert!(starts_httptest_server(
            "import . \"net/http/httptest\"\nvar s = NewUnstartedServer(h)"
        ));
        for src in [
            // A mention is not an import.
            &format!("// uses \"net/http/httptest\"{server}"),
            &format!("var p = \"net/http/httptest\"{server}"),
            "paths := []string{\n\t\"net/http/httptest\",\n}",
            // Imported, but no socket: NewRequest and NewRecorder are in-memory.
            "import \"net/http/httptest\"\nvar r = httptest.NewRecorder()",
            "import _ \"net/http/httptest\"\nvar s = httptest.NewServer(h)",
            // Server call only in a comment.
            "import \"net/http/httptest\"\n// httptest.NewServer(h)",
            // Analyzer/codegen fixture: a whole Go file in a raw string.
            "import \"testing\"\n\nconst fixture = `package x\n\nimport (\n\t\"net/http/httptest\"\n)\n`\n",
        ] {
            assert!(!starts_httptest_server(src), "{src}");
        }
    }

    #[test]
    fn go_without_httptest_proposes_nothing() {
        let dir = setup_dir();
        fs::write(dir.path().join("go.mod"), "module example.com/test").unwrap();
        fs::write(
            dir.path().join("main_test.go"),
            "package main\n\nimport \"testing\"\n",
        )
        .unwrap();
        // httptest outside a _test.go file does not count.
        fs::write(
            dir.path().join("helper.go"),
            "package main\n\nimport \"net/http/httptest\"\n",
        )
        .unwrap();
        assert!(!go_localhost_any(dir.path()));
    }

    #[test]
    fn go_httptest_scan_skips_vendor_and_testdata() {
        let dir = setup_dir();
        fs::write(dir.path().join("go.mod"), "module example.com/test").unwrap();
        for sub in ["vendor/example.com/dep", "testdata"] {
            fs::create_dir_all(dir.path().join(sub)).unwrap();
            fs::write(
                dir.path().join(sub).join("x_test.go"),
                "import \"net/http/httptest\"\nvar s = httptest.NewServer(nil)\n",
            )
            .unwrap();
        }
        assert!(!go_localhost_any(dir.path()));
    }

    // ── Playwright detector ──────────────────────────────────────────

    #[test]
    fn playwright_detects_from_package_json() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("package.json"),
            r#"{"devDependencies":{"@playwright/test":"^1.40"}}"#,
        )
        .unwrap();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().any(|d| d.name == "Playwright"));
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowCacheExec("ms-playwright".to_string()))
        );
    }

    // ── Env files detector ───────────────────────────────────────────

    /// Returns true if we can write .env files (blocked inside cplt sandbox).
    fn can_write_env_files() -> bool {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".env.example"), "test=1").is_ok()
    }

    #[test]
    fn env_detects_sensitive_vars() {
        if !can_write_env_files() {
            eprintln!("SKIP: .env writes blocked (running inside sandbox)");
            return;
        }
        let dir = setup_dir();
        fs::write(
            dir.path().join(".env.example"),
            "DATABASE_URL=postgres://...\nAPI_SECRET_KEY=changeme\nDEBUG=true\n",
        )
        .unwrap();
        let report = detect_project(dir.path());
        assert!(
            report
                .detections
                .iter()
                .any(|d| d.name == "Environment secrets")
        );
        assert!(
            report
                .suggestions
                .contains(&Suggestion::DenyEnv("API_SECRET_KEY".to_string()))
        );
        // DEBUG should not be flagged
        assert!(
            !report
                .suggestions
                .contains(&Suggestion::DenyEnv("DEBUG".to_string()))
        );
    }

    #[test]
    fn env_ignores_non_sensitive_vars() {
        if !can_write_env_files() {
            eprintln!("SKIP: .env writes blocked (running inside sandbox)");
            return;
        }
        let dir = setup_dir();
        fs::write(
            dir.path().join(".env.example"),
            "PORT=3000\nDEBUG=true\nLOG_LEVEL=info\n",
        )
        .unwrap();
        let report = detect_project(dir.path());
        // No sensitive vars → no detection
        assert!(
            report
                .detections
                .iter()
                .all(|d| d.name != "Environment secrets")
        );
    }

    #[test]
    fn env_skips_invalid_var_names() {
        if !can_write_env_files() {
            eprintln!("SKIP: .env writes blocked (running inside sandbox)");
            return;
        }
        let dir = setup_dir();
        fs::write(
            dir.path().join(".env.example"),
            "SECRET-KEY=foo\nSECRET.TOKEN=bar\nDB_PASSWORD=xxx\nAPI_KEY=yyy\n",
        )
        .unwrap();
        let report = detect_project(dir.path());
        let det = report
            .detections
            .iter()
            .find(|d| d.name == "Environment secrets")
            .unwrap();
        // Only valid identifiers should be suggested
        let deny_envs: Vec<_> = det
            .suggestions
            .iter()
            .filter_map(|s| match s {
                Suggestion::DenyEnv(v) => Some(v.as_str()),
                _ => None,
            })
            .collect();
        assert!(deny_envs.contains(&"DB_PASSWORD"));
        assert!(deny_envs.contains(&"API_KEY"));
        assert!(
            !deny_envs.contains(&"SECRET-KEY"),
            "hyphenated name should be skipped"
        );
        assert!(
            !deny_envs.contains(&"SECRET.TOKEN"),
            "dotted name should be skipped"
        );
    }

    // ── Integration: multi-ecosystem ─────────────────────────────────

    #[test]
    fn multi_ecosystem_project() {
        let dir = setup_dir();
        fs::write(dir.path().join("build.gradle.kts"), "plugins {}").unwrap();
        fs::write(dir.path().join("Dockerfile"), "FROM openjdk:17").unwrap();
        fs::write(
            dir.path().join("docker-compose.yml"),
            "services:\n  db:\n    ports:\n      - \"5432:5432\"\n",
        )
        .unwrap();

        let report = detect_project(dir.path());
        assert!(report.detections.iter().any(|d| d.name.contains("JVM")));
        assert!(report.detections.iter().any(|d| d.name == "Docker"));
        // Suggestions merged from both
        assert!(
            report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowJvmAttach))
        );
        assert!(
            report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowDocker))
        );
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(5432))
        );
    }

    #[test]
    fn empty_project_no_detections() {
        let dir = setup_dir();
        let report = detect_project(dir.path());
        assert!(report.detections.is_empty());
        assert!(report.suggestions.is_empty());
        assert!(report.diagnostics.is_empty());
    }

    // ── Helper function tests ────────────────────────────────────────

    #[test]
    fn port_detection_patterns() {
        assert_eq!(
            detect_port_in_scripts(r#""dev": "next dev --port 3001""#),
            Some(3001)
        );
        assert_eq!(
            detect_port_in_scripts(r#""dev": "vite --port=5173""#),
            Some(5173)
        );
        assert_eq!(
            detect_port_in_scripts(r#""dev": "webpack serve -p 8080""#),
            Some(8080)
        );
        assert_eq!(detect_port_in_scripts(r#""dev": "node server.js""#), None);
    }

    #[test]
    fn compose_port_extraction() {
        let content = r#"
services:
  web:
    ports:
      - "3000:3000"
      - "8443:443"
  db:
    ports:
      - "5432:5432"
"#;
        let ports = extract_compose_ports(content);
        assert!(ports.contains(&3000));
        assert!(ports.contains(&8443));
        assert!(ports.contains(&5432));
    }

    #[test]
    fn compose_extends_file_extraction() {
        let content = r#"
services:
  grafana:
    extends:
      file: .config/docker-compose-base.yaml
      service: grafana
  mimir:
    ports:
      - "9009:9009"
"#;
        let files = extract_extends_files(content);
        assert_eq!(files, vec![".config/docker-compose-base.yaml"]);
    }

    #[test]
    fn compose_extends_rejects_traversal() {
        let content = r"
services:
  evil:
    extends:
      file: ../../etc/passwd
      service: hack
";
        let files = extract_extends_files(content);
        assert!(files.is_empty(), "path traversal should be rejected");
    }

    #[test]
    fn docker_follows_extends_for_ports() {
        let dir = setup_dir();
        let config_dir = dir.path().join(".config");
        fs::create_dir_all(&config_dir).unwrap();

        fs::write(
            dir.path().join("docker-compose.yaml"),
            r#"services:
  grafana:
    extends:
      file: .config/docker-compose-base.yaml
      service: grafana
  mimir:
    ports:
      - "9009:9009"
"#,
        )
        .unwrap();

        fs::write(
            config_dir.join("docker-compose-base.yaml"),
            "services:\n  grafana:\n    ports:\n      - 3000:3000/tcp\n      - 2345:2345/tcp\n",
        )
        .unwrap();

        let report = detect_project(dir.path());
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(9009))
        );
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(3000))
        );
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(2345))
        );
    }

    #[test]
    fn docker_scans_alternate_compose_files() {
        let dir = setup_dir();
        fs::write(dir.path().join("Dockerfile"), "FROM node:20").unwrap();
        fs::write(
            dir.path().join("docker-compose.yaml"),
            "services:\n  web:\n    ports:\n      - \"3000:3000\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("docker-compose.demo.yaml"),
            "services:\n  demo:\n    ports:\n      - \"8080:8080\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("compose.dev.yml"),
            "services:\n  dev:\n    ports:\n      - \"4200:4200\"\n",
        )
        .unwrap();

        let report = detect_project(dir.path());
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(3000))
        );
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(8080))
        );
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(4200))
        );
    }

    #[test]
    fn sandbox_flag_key_names() {
        assert_eq!(SandboxFlag::AllowJvmAttach.key_name(), "allow_jvm_attach");
        assert_eq!(SandboxFlag::AllowDocker.key_name(), "allow_docker");
        assert_eq!(
            SandboxFlag::AllowLifecycleScripts.key_name(),
            "allow_lifecycle_scripts"
        );
        assert_eq!(SandboxFlag::AllowBrowser.key_name(), "allow_browser");
        assert_eq!(SandboxFlag::AllowEnvFiles.key_name(), "allow_env_files");
        assert_eq!(
            SandboxFlag::AllowLocalhostAny.key_name(),
            "allow_localhost_any"
        );
        assert_eq!(SandboxFlag::AllowGpgSigning.key_name(), "allow_gpg_signing");
        assert_eq!(SandboxFlag::AllowTmpExec.key_name(), "allow_tmp_exec");
    }

    // ── Spring Boot detector ─────────────────────────────────────────

    #[test]
    fn spring_boot_detected() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("build.gradle.kts"),
            r#"plugins { id("org.springframework.boot") version "4.0" }"#,
        )
        .unwrap();
        let res_dir = dir.path().join("src/main/resources");
        fs::create_dir_all(&res_dir).unwrap();
        fs::write(
            res_dir.join("application.yml"),
            "spring:\n  datasource:\n    url: jdbc:postgresql://localhost/db\n",
        )
        .unwrap();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().any(|d| d.name == "Spring Boot"));
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(8080))
        );
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(5432))
        );
    }

    #[test]
    fn spring_boot_not_detected_without_gradle() {
        let dir = setup_dir();
        let res_dir = dir.path().join("src/main/resources");
        fs::create_dir_all(&res_dir).unwrap();
        fs::write(
            res_dir.join("application.yml"),
            "spring:\n  profiles: dev\n",
        )
        .unwrap();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().all(|d| d.name != "Spring Boot"));
    }

    // ── Ktor detector ────────────────────────────────────────────────

    #[test]
    fn ktor_detected() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("build.gradle.kts"),
            "plugins {\n  alias(libs.plugins.ktor)\n}\ndependencies {\n  implementation(libs.ktor.server.core)\n}\n",
        )
        .unwrap();
        let res_dir = dir.path().join("src/main/resources");
        fs::create_dir_all(&res_dir).unwrap();
        fs::write(res_dir.join("application.conf"), "ktor { }").unwrap();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().any(|d| d.name == "Ktor"));
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(8080))
        );
    }

    // ── TestContainers detector ──────────────────────────────────────

    #[test]
    fn testcontainers_detected() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("build.gradle.kts"),
            "dependencies {\n  testImplementation(\"org.testcontainers:postgresql:1.19\")\n  testImplementation(\"org.testcontainers:kafka:1.19\")\n}\n",
        )
        .unwrap();
        let report = detect_project(dir.path());
        let tc = report
            .detections
            .iter()
            .find(|d| d.name == "TestContainers")
            .unwrap();
        assert!(tc.signals.iter().any(
            |s| matches!(s, Signal::FileContains { reason, .. } if reason.contains("PostgreSQL"))
        ));
        assert!(
            report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowDocker))
        );
        assert!(
            report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowLocalhostAny))
        );
    }

    // ── Next.js config detector ──────────────────────────────────────

    #[test]
    fn nextjs_config_detected() {
        let dir = setup_dir();
        fs::write(dir.path().join("next.config.ts"), "export default {}").unwrap();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().any(|d| d.name == "Next.js"));
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(3000))
        );
        assert!(
            report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowLocalhostAny))
        );
    }

    // ── Vite config detector ─────────────────────────────────────────

    #[test]
    fn vite_config_detected() {
        let dir = setup_dir();
        fs::write(dir.path().join("vite.config.ts"), "export default {}").unwrap();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().any(|d| d.name == "Vite"));
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(5173))
        );
    }

    // ── Flyway detector ──────────────────────────────────────────────

    #[test]
    fn flyway_detected_from_migration_dir() {
        let dir = setup_dir();
        let migration_dir = dir.path().join("src/main/resources/db/migration");
        fs::create_dir_all(&migration_dir).unwrap();
        fs::write(
            migration_dir.join("V1__init.sql"),
            "CREATE TABLE t(id INT);",
        )
        .unwrap();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().any(|d| d.name == "Flyway"));
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(5432))
        );
    }

    #[test]
    fn flyway_detected_ktor_style() {
        let dir = setup_dir();
        let migration_dir = dir.path().join("src/main/resources/db/migrations");
        fs::create_dir_all(&migration_dir).unwrap();
        fs::write(
            migration_dir.join("V1__init.sql"),
            "CREATE TABLE t(id INT);",
        )
        .unwrap();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().any(|d| d.name == "Flyway"));
    }

    // ── Cypress detector ─────────────────────────────────────────────

    #[test]
    fn cypress_detected() {
        let dir = setup_dir();
        fs::write(dir.path().join("cypress.config.ts"), "export default {}").unwrap();
        fs::create_dir(dir.path().join("cypress")).unwrap();
        let report = detect_project(dir.path());
        assert!(report.detections.iter().any(|d| d.name == "Cypress"));
        assert!(
            report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowLocalhostAny))
        );
        // allow_browser is an escape hatch (unscoped `lsopen` -> launchd runs
        // the target outside the profile) and is never auto-proposed.
        assert!(
            !report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowBrowser))
        );
    }

    // ── Nav full-stack archetype ──────────────────────────────────────

    #[test]
    fn nav_spring_boot_archetype() {
        let dir = setup_dir();
        // Gradle + Spring Boot
        fs::write(
            dir.path().join("build.gradle.kts"),
            "plugins { id(\"org.springframework.boot\") }\ndependencies { testImplementation(\"org.testcontainers:postgresql:1.19\") }\n",
        )
        .unwrap();
        // application.yml
        let res_dir = dir.path().join("src/main/resources");
        fs::create_dir_all(&res_dir).unwrap();
        fs::write(
            res_dir.join("application.yml"),
            "spring:\n  datasource:\n    url: jdbc:postgresql://localhost\n",
        )
        .unwrap();
        // Flyway
        let migration_dir = res_dir.join("db/migration");
        fs::create_dir_all(&migration_dir).unwrap();
        fs::write(
            migration_dir.join("V1__init.sql"),
            "CREATE TABLE t(id INT);",
        )
        .unwrap();
        // Docker
        fs::write(dir.path().join("Dockerfile"), "FROM eclipse-temurin:21").unwrap();

        let report = detect_project(dir.path());
        let names: Vec<&str> = report.detections.iter().map(|d| d.name).collect();
        assert!(names.contains(&"JVM (Gradle)"), "missing JVM: {names:?}");
        assert!(names.contains(&"Docker"), "missing Docker: {names:?}");
        assert!(
            names.contains(&"Spring Boot"),
            "missing Spring Boot: {names:?}"
        );
        assert!(
            names.contains(&"TestContainers"),
            "missing TestContainers: {names:?}"
        );
        assert!(names.contains(&"Flyway"), "missing Flyway: {names:?}");

        // Merged suggestions
        assert!(
            report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowJvmAttach))
        );
        assert!(
            report
                .suggestions
                .contains(&Suggestion::Propose(SandboxFlag::AllowDocker))
        );
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(5432))
        );
        assert!(
            report
                .suggestions
                .contains(&Suggestion::AllowLocalhost(8080))
        );
    }

    /// A pinned tool the host lacks cannot be installed inside cplt, and the
    /// error ("Operation not permitted") does not say to run it outside.
    #[test]
    fn mise_tools_get_a_diagnostic() {
        for file in ["mise.toml", ".mise.toml", ".config/mise.toml"] {
            let dir = setup_dir();
            fs::create_dir_all(dir.path().join(".config")).unwrap();
            fs::write(dir.path().join(file), "[tools] # pinned\nnode = \"24\"\n").unwrap();
            let report = detect_project(dir.path());
            assert!(report.detections.iter().any(|d| d.name == "mise"), "{file}");
            assert!(
                report
                    .diagnostics
                    .iter()
                    .any(|d| d.detector == "mise" && d.message.contains("mise install")),
                "{file}"
            );
            assert!(report.suggestions.is_empty(), "{file}: nothing to grant");
        }
    }

    /// Any TOML spelling of the table counts, and the directory is named so
    /// a workspace member's diagnostic says where to run the install.
    #[test]
    fn mise_tools_any_spelling_names_the_directory() {
        for content in ["tools.node = \"24\"\n", "tools = { node = \"24\" }\n"] {
            let dir = setup_dir();
            fs::write(dir.path().join("mise.toml"), content).unwrap();
            let report = detect_project(dir.path());
            let root = dir.path().display().to_string();
            assert!(
                report
                    .diagnostics
                    .iter()
                    .any(|d| d.detector == "mise" && d.message.contains(&root)),
                "{content}: {:?}",
                report.diagnostics
            );
        }
    }

    #[test]
    fn mise_local_and_dot_mise_configs_count() {
        for file in ["mise.local.toml", ".mise.local.toml", ".mise/config.toml"] {
            let dir = setup_dir();
            fs::create_dir_all(dir.path().join(".mise")).unwrap();
            fs::write(dir.path().join(file), "[tools]\nnode = \"24\"\n").unwrap();
            let report = detect_project(dir.path());
            assert!(report.detections.iter().any(|d| d.name == "mise"), "{file}");
        }
    }

    /// doctor finds the directory to ask mise about from the diagnostic, so
    /// the parser must stay in step with the message.
    #[test]
    fn mise_diagnostic_dir_round_trips() {
        let dir = setup_dir();
        fs::write(dir.path().join("mise.toml"), "[tools]\nnode = \"24\"\n").unwrap();
        let report = detect_project(dir.path());
        let diag = report
            .diagnostics
            .iter()
            .find(|d| d.detector == "mise")
            .unwrap();
        assert_eq!(mise_diagnostic_dir(diag).as_deref(), Some(dir.path()));
        let other = Diagnostic {
            detector: "node",
            message: "Run `mise install` in /x outside cplt".to_string(),
        };
        assert_eq!(mise_diagnostic_dir(&other), None);
    }

    /// Unknown means keep warning: a directory mise cannot run in is not
    /// evidence that nothing is missing.
    #[test]
    fn mise_reports_missing_when_it_cannot_tell() {
        assert!(mise_reports_missing(Path::new(
            "/nonexistent/cplt-mise-probe"
        )));
    }

    /// With a trusted mise and nothing pinned, nothing is missing. Skipped on
    /// hosts without mise in the trusted bin dirs, where the answer is
    /// always "keep the warning".
    #[test]
    fn mise_reports_nothing_missing_without_pins() {
        if crate::git::trusted_binary("mise").is_none() {
            return;
        }
        let dir = setup_dir();
        assert!(!mise_reports_missing(dir.path()));
    }

    /// Tasks alone install nothing, so there is nothing to warn about, even
    /// when a task body mentions `[tools]`.
    #[test]
    fn mise_without_tools_is_silent() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("mise.toml"),
            "[tasks.test]\nrun = \"\"\"\n[tools]\n\"\"\"\n",
        )
        .unwrap();
        let report = detect_project(dir.path());
        assert!(!report.detections.iter().any(|d| d.name == "mise"));
    }

    // ── Global detector tests ────────────────────────────────────────

    #[test]
    fn global_gradle_wrapper_suggests_nothing() {
        // The Gradle wrapper runs `java -jar gradle-wrapper.jar` and starts Gradle
        // in-process from the unpacked distribution's JARs — nothing is exec'd out of
        // ~/.gradle/wrapper/dists/, and allow_cache_exec can only reach
        // ~/Library/Caches anyway. See issue #192.
        let home = tempfile::tempdir().unwrap();
        let dists = home.path().join(".gradle/wrapper/dists");
        std::fs::create_dir_all(&dists).unwrap();
        std::fs::write(dists.join("gradle-8.5-bin"), "").unwrap();

        let report = detect_global(home.path());
        assert!(
            !report
                .detections
                .iter()
                .flat_map(|d| &d.suggestions)
                .any(|s| matches!(s, GlobalSuggestion::CacheExec(v) if v == "gradle"))
        );
    }

    #[test]
    fn global_detect_playwright_cache() {
        let home = tempfile::tempdir().unwrap();
        // macOS path
        let pw = home.path().join("Library/Caches/ms-playwright");
        std::fs::create_dir_all(&pw).unwrap();

        let report = detect_global(home.path());
        assert!(
            report
                .detections
                .iter()
                .any(|d| d.name == "Playwright browsers")
        );
    }

    #[test]
    fn global_detect_cypress_cache() {
        let home = tempfile::tempdir().unwrap();
        let cache = if cfg!(target_os = "macos") {
            home.path().join("Library/Caches/Cypress")
        } else {
            home.path().join(".cache/Cypress")
        };
        std::fs::create_dir_all(cache).unwrap();

        let detection = detect_global_cypress(home.path()).expect("Cypress cache must be detected");
        assert!(
            detection
                .suggestions
                .contains(&GlobalSuggestion::CacheExec("Cypress".to_string()))
        );
    }

    #[test]
    fn global_detect_gpg_dir() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(".gnupg")).unwrap();

        let report = detect_global(home.path());
        // GPG dir alone triggers detection (even without git config)
        assert!(report.detections.iter().any(|d| d.name == "GPG signing"));
    }

    #[test]
    fn global_detect_gradle_credentials() {
        let home = tempfile::tempdir().unwrap();
        let props = home.path().join(".gradle/gradle.properties");
        std::fs::create_dir_all(props.parent().unwrap()).unwrap();
        std::fs::write(&props, "nexusUrl=https://maven.nav.no\n").unwrap();

        let report = detect_global(home.path());
        assert!(
            report
                .detections
                .iter()
                .any(|d| d.name == "Gradle registry credentials")
        );
        assert!(report.detections.iter().flat_map(|d| &d.suggestions).any(
            |s| matches!(s, GlobalSuggestion::AllowRead(p) if p.contains("gradle.properties"))
        ));
    }

    /// The spelling GitHub Packages actually uses, and the one 94 `navikt`
    /// `build.gradle.kts` files read: no "repository", no "nexus", no
    /// "artifactory" anywhere in the file (#432).
    #[test]
    fn global_detect_gradle_github_packages_credentials() {
        let home = tempfile::tempdir().unwrap();
        let props = home.path().join(".gradle/gradle.properties");
        std::fs::create_dir_all(props.parent().unwrap()).unwrap();
        std::fs::write(
            &props,
            "githubUser=x-access-token\ngithubPassword=ghp_secret\n",
        )
        .unwrap();

        let report = detect_global(home.path());
        assert!(
            report
                .detections
                .iter()
                .any(|d| d.name == "Gradle registry credentials"),
            "githubUser/githubPassword is a registry credential: {:?}",
            report.detections.iter().map(|d| d.name).collect::<Vec<_>>()
        );
    }

    /// The shape that breaks most navikt frontends: a whole scope mapped to
    /// GitHub Packages, with the token in the file. Without the `~/.npmrc`
    /// grant the install returns 401 rather than degrading.
    #[test]
    fn scoped_auth_registry_finds_the_scope_that_needs_a_token() {
        assert_eq!(
            scoped_auth_registry(
                "@navikt:registry=https://npm.pkg.github.com\n\
                 //npm.pkg.github.com/:_authToken=${NPM_AUTH_TOKEN}\n"
            )
            .as_deref(),
            Some("@navikt")
        );
        // Credentials for a self-hosted registry count the same as GitHub's.
        assert_eq!(
            scoped_auth_registry(
                "@acme:registry=https://nexus.example.internal/repository/npm/\n\
                 //nexus.example.internal/:username=svc\n"
            )
            .as_deref(),
            Some("@acme")
        );
        // GitHub Packages with the token in ~/.npmrc, as navikt repos do:
        // the project file names no credentials, the install still needs one.
        assert_eq!(
            scoped_auth_registry("@navikt:registry=https://npm.pkg.github.com\n").as_deref(),
            Some("@navikt")
        );
        assert_eq!(
            scoped_auth_registry("@navikt:registry=https://NPM.PKG.GITHUB.COM/\n").as_deref(),
            Some("@navikt")
        );
        for quoted in [
            "@navikt:registry=\"https://npm.pkg.github.com\"\n",
            "@navikt:registry='https://npm.pkg.github.com/'\n",
        ] {
            assert_eq!(
                scoped_auth_registry(quoted).as_deref(),
                Some("@navikt"),
                "{quoted}"
            );
        }
    }

    /// navikt frontends map `@navikt` to GitHub Packages and keep the token in
    /// `~/.npmrc`. Inside cplt that is an E401 with nothing pointing back at
    /// the sandbox, so `init` and `doctor` must name the grant.
    #[test]
    fn node_github_packages_scope_names_the_grant() {
        let dir = setup_dir();
        fs::write(dir.path().join("package.json"), "{}").unwrap();
        fs::write(
            dir.path().join(".npmrc"),
            "@navikt:registry=https://npm.pkg.github.com\n",
        )
        .unwrap();
        let report = detect_project(dir.path());
        let diag = report
            .diagnostics
            .iter()
            .find(|d| d.detector == "node" && d.message.contains("@navikt"))
            .expect("a diagnostic for the GitHub Packages scope");
        assert!(diag.message.contains("sandbox.allow_build_credentials"));
        assert!(diag.message.contains("allow.read"));
    }

    /// The suggestion already fires for any project `.npmrc`. This signal is
    /// the one that says the grant is not optional, so it must not fire for a
    /// file that only sets preferences — an operator who is warned about
    /// nothing stops reading the warnings.
    #[test]
    fn scoped_auth_registry_ignores_npmrc_without_credentials() {
        for npmrc in [
            "save-exact=true\nengine-strict=true\n",
            // A scope on a self-hosted registry, but no token anywhere.
            "@acme:registry=https://nexus.example.internal/repository/npm/\n",
            // Hosts that only contain GitHub Packages' name.
            "@acme:registry=https://registry.example/npm.pkg.github.com/\n",
            "@acme:registry=https://npm.pkg.github.com.evil.example/\n",
            // Credentials, but the scope resolves from public npm.
            "@acme:registry=https://registry.npmjs.org/\n\
             //npm.pkg.github.com/:_authToken=x\n",
            // Commented out.
            "# @navikt:registry=https://npm.pkg.github.com\n\
             ; //npm.pkg.github.com/:_authToken=x\n",
        ] {
            assert_eq!(
                scoped_auth_registry(npmrc),
                None,
                "must not fire for:\n{npmrc}"
            );
        }
    }

    /// A commented-out entry is a credential the developer turned off. Raising
    /// a proposal for it asks the operator to widen the sandbox for nothing.
    #[test]
    fn global_detect_gradle_ignores_commented_out_credentials() {
        let home = tempfile::tempdir().unwrap();
        let props = home.path().join(".gradle/gradle.properties");
        std::fs::create_dir_all(props.parent().unwrap()).unwrap();
        std::fs::write(
            &props,
            "# githubUser=x-access-token\n! githubPassword=ghp_secret\norg.gradle.jvmargs=-Xmx2g\n",
        )
        .unwrap();

        let report = detect_global(home.path());
        assert!(
            !report
                .detections
                .iter()
                .any(|d| d.name == "Gradle registry credentials"),
            "commented-out entries are not credentials in force: {:?}",
            report.detections.iter().map(|d| d.name).collect::<Vec<_>>()
        );
    }

    #[test]
    fn global_detect_gradle_credentials_no_match() {
        let home = tempfile::tempdir().unwrap();
        let props = home.path().join(".gradle/gradle.properties");
        std::fs::create_dir_all(props.parent().unwrap()).unwrap();
        std::fs::write(&props, "org.gradle.daemon=true\n").unwrap();

        let report = detect_global(home.path());
        assert!(
            !report
                .detections
                .iter()
                .any(|d| d.name == "Gradle registry credentials")
        );
    }

    #[test]
    fn global_detect_npmrc_credentials() {
        let home = tempfile::tempdir().unwrap();
        let npmrc = home.path().join(".npmrc");
        std::fs::write(
            &npmrc,
            "registry=https://npm.pkg.github.com\n_authToken=secret",
        )
        .unwrap();

        let report = detect_global(home.path());
        assert!(
            report
                .detections
                .iter()
                .any(|d| d.name == "npm registry credentials")
        );
        assert!(
            report
                .detections
                .iter()
                .flat_map(|d| &d.suggestions)
                .any(|s| matches!(s, GlobalSuggestion::AllowRead(p) if p.contains(".npmrc")))
        );
    }

    #[test]
    fn global_detect_npmrc_no_match() {
        let home = tempfile::tempdir().unwrap();
        let npmrc = home.path().join(".npmrc");
        std::fs::write(&npmrc, "# just a comment").unwrap();

        let report = detect_global(home.path());
        assert!(
            !report
                .detections
                .iter()
                .any(|d| d.name == "npm registry credentials")
        );
    }

    #[test]
    fn global_detect_m2_settings_credentials() {
        let home = tempfile::tempdir().unwrap();
        let settings = home.path().join(".m2/settings.xml");
        std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
        std::fs::write(
            &settings,
            "<settings><servers><server><id>nexus</id></server></servers></settings>",
        )
        .unwrap();

        let report = detect_global(home.path());
        assert!(
            report
                .detections
                .iter()
                .any(|d| d.name == "Maven repository settings")
        );
        assert!(
            report
                .detections
                .iter()
                .flat_map(|d| &d.suggestions)
                .any(|s| matches!(s, GlobalSuggestion::AllowRead(p) if p.contains("settings.xml")))
        );
    }

    // ── Workspace discovery tests ───────────────────────────────────

    #[test]
    fn workspace_npm_workspaces_array() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"mono","workspaces":["packages/*","apps/web"]}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("packages/ui")).unwrap();
        fs::create_dir_all(dir.path().join("packages/utils")).unwrap();
        fs::create_dir_all(dir.path().join("apps/web")).unwrap();

        let (members, diagnostics) = discover_workspace_members(dir.path());
        assert!(diagnostics.is_empty(), "diagnostics: {diagnostics:?}");

        let paths: Vec<&str> = members.iter().map(|m| m.relative_path.as_str()).collect();
        assert!(paths.contains(&"apps/web"), "missing apps/web: {paths:?}");
        assert!(
            paths.contains(&"packages/ui"),
            "missing packages/ui: {paths:?}"
        );
        assert!(
            paths.contains(&"packages/utils"),
            "missing packages/utils: {paths:?}"
        );
        assert!(
            members
                .iter()
                .all(|m| m.source == WorkspaceSource::PackageJson),
            "wrong source"
        );
    }

    #[test]
    fn workspace_yarn_classic_object_form() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"mono","workspaces":{"packages":["libs/*"]}}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("libs/shared")).unwrap();

        let (members, _) = discover_workspace_members(dir.path());
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].relative_path, "libs/shared");
    }

    #[test]
    fn workspace_pnpm_workspace_yaml() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - 'packages/*'\n  - '!packages/legacy'\n  - 'apps/web'\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("packages/ui")).unwrap();
        fs::create_dir_all(dir.path().join("packages/legacy")).unwrap();
        fs::create_dir_all(dir.path().join("apps/web")).unwrap();

        let (members, _) = discover_workspace_members(dir.path());
        let paths: Vec<&str> = members.iter().map(|m| m.relative_path.as_str()).collect();
        assert!(
            paths.contains(&"packages/ui"),
            "missing packages/ui: {paths:?}"
        );
        assert!(paths.contains(&"apps/web"), "missing apps/web: {paths:?}");
        assert!(
            members
                .iter()
                .all(|m| m.source == WorkspaceSource::PnpmWorkspace),
            "wrong source"
        );
    }

    #[test]
    fn workspace_cargo_workspace() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/experimental\"]\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("crates/core")).unwrap();
        fs::create_dir_all(dir.path().join("crates/cli")).unwrap();
        fs::create_dir_all(dir.path().join("crates/experimental")).unwrap();

        let (members, _) = discover_workspace_members(dir.path());
        let paths: Vec<&str> = members.iter().map(|m| m.relative_path.as_str()).collect();
        assert!(paths.contains(&"crates/core"), "missing crates/core");
        assert!(paths.contains(&"crates/cli"), "missing crates/cli");
        assert!(
            !paths.contains(&"crates/experimental"),
            "experimental should be excluded"
        );
        assert!(
            members
                .iter()
                .all(|m| m.source == WorkspaceSource::CargoWorkspace),
            "wrong source"
        );
    }

    #[test]
    fn workspace_gradle_settings() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("settings.gradle.kts"),
            "rootProject.name = \"mono\"\ninclude(\"app\", \"lib\")\ninclude(\":services:api\")\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("app")).unwrap();
        fs::create_dir_all(dir.path().join("lib")).unwrap();
        fs::create_dir_all(dir.path().join("services/api")).unwrap();

        let (members, _) = discover_workspace_members(dir.path());
        let paths: Vec<&str> = members.iter().map(|m| m.relative_path.as_str()).collect();
        assert!(paths.contains(&"app"), "missing app: {paths:?}");
        assert!(paths.contains(&"lib"), "missing lib: {paths:?}");
        assert!(
            paths.contains(&"services/api"),
            "missing services/api: {paths:?}"
        );
    }

    #[test]
    fn workspace_gradle_groovy() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("settings.gradle"),
            "include 'app', 'core'\ninclude ':services:worker'\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("app")).unwrap();
        fs::create_dir_all(dir.path().join("core")).unwrap();
        fs::create_dir_all(dir.path().join("services/worker")).unwrap();

        let (members, _) = discover_workspace_members(dir.path());
        let paths: Vec<&str> = members.iter().map(|m| m.relative_path.as_str()).collect();
        assert!(paths.contains(&"app"), "missing app: {paths:?}");
        assert!(paths.contains(&"core"), "missing core: {paths:?}");
        assert!(
            paths.contains(&"services/worker"),
            "missing services/worker: {paths:?}"
        );
    }

    #[test]
    fn workspace_go_work() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("go.work"),
            "go 1.23.0\n\nuse (\n    ./service-a\n    ./service-b\n)\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("service-a")).unwrap();
        fs::create_dir_all(dir.path().join("service-b")).unwrap();

        let (members, _) = discover_workspace_members(dir.path());
        let paths: Vec<&str> = members.iter().map(|m| m.relative_path.as_str()).collect();
        assert!(paths.contains(&"service-a"), "missing service-a: {paths:?}");
        assert!(paths.contains(&"service-b"), "missing service-b: {paths:?}");
        assert!(
            members.iter().all(|m| m.source == WorkspaceSource::GoWork),
            "wrong source"
        );
    }

    #[test]
    fn workspace_go_work_single_line() {
        let dir = setup_dir();
        fs::write(dir.path().join("go.work"), "go 1.23.0\n\nuse ./mymod\n").unwrap();
        fs::create_dir_all(dir.path().join("mymod")).unwrap();

        let (members, _) = discover_workspace_members(dir.path());
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].relative_path, "mymod");
    }

    #[test]
    fn workspace_rejects_traversal() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("package.json"),
            r#"{"workspaces":["../escape","packages/*"]}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("packages/ok")).unwrap();

        let (members, diagnostics) = discover_workspace_members(dir.path());
        assert!(
            !members.iter().any(|m| m.relative_path.contains("escape")),
            "traversal should be rejected"
        );
        assert!(
            diagnostics.iter().any(|d| d.message.contains("traversal")),
            "should have traversal diagnostic"
        );
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].relative_path, "packages/ok");
    }

    #[test]
    fn workspace_skips_root_member() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("package.json"),
            r#"{"workspaces":[".","packages/*"]}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("packages/ui")).unwrap();

        let (members, _) = discover_workspace_members(dir.path());
        assert_eq!(members.len(), 1, "root should be skipped");
        assert_eq!(members[0].relative_path, "packages/ui");
    }

    #[test]
    fn workspace_deduplicates_members() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "packages:\n  - 'apps/web'\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"workspaces":["apps/web"]}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("apps/web")).unwrap();

        let (members, _) = discover_workspace_members(dir.path());
        assert_eq!(members.len(), 1, "duplicate should be removed");
    }

    #[test]
    fn workspace_nonexistent_dirs_ignored() {
        let dir = setup_dir();
        fs::write(
            dir.path().join("package.json"),
            r#"{"workspaces":["packages/*","ghost"]}"#,
        )
        .unwrap();

        let (members, _) = discover_workspace_members(dir.path());
        assert!(members.is_empty(), "nonexistent dirs should be skipped");
    }

    #[cfg(unix)]
    #[test]
    fn workspace_rejects_symlink_outside_root() {
        let dir = setup_dir();
        let outside = setup_dir();
        fs::create_dir_all(outside.path().join("evil")).unwrap();

        std::os::unix::fs::symlink(outside.path().join("evil"), dir.path().join("escape")).unwrap();

        fs::write(
            dir.path().join("package.json"),
            r#"{"workspaces":["escape"]}"#,
        )
        .unwrap();

        let (members, diagnostics) = discover_workspace_members(dir.path());
        assert!(
            members.is_empty(),
            "symlink outside root should be rejected"
        );
        assert!(
            diagnostics.iter().any(|d| d.message.contains("outside")),
            "should have outside-root diagnostic"
        );
    }

    // ── Fallback scan tests ─────────────────────────────────────────

    #[test]
    fn fallback_finds_subprojects() {
        let dir = setup_dir();
        fs::create_dir_all(dir.path().join("apps/web")).unwrap();
        fs::write(dir.path().join("apps/web/package.json"), "{}").unwrap();
        fs::create_dir_all(dir.path().join("services/api")).unwrap();
        fs::write(dir.path().join("services/api/Cargo.toml"), "").unwrap();

        let (members, diagnostics) = scan_for_subprojects(dir.path());
        assert!(diagnostics.is_empty());
        let paths: Vec<&str> = members.iter().map(|m| m.relative_path.as_str()).collect();
        assert!(
            paths.iter().any(|p| p.contains("web")),
            "missing web: {paths:?}"
        );
        assert!(
            paths.iter().any(|p| p.contains("api")),
            "missing api: {paths:?}"
        );
        assert!(
            members
                .iter()
                .all(|m| m.source == WorkspaceSource::Fallback),
            "wrong source"
        );
    }

    #[test]
    fn fallback_skips_node_modules() {
        let dir = setup_dir();
        fs::create_dir_all(dir.path().join("node_modules/foo")).unwrap();
        fs::write(dir.path().join("node_modules/foo/package.json"), "{}").unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();

        let (members, _) = scan_for_subprojects(dir.path());
        assert!(
            !members
                .iter()
                .any(|m| m.relative_path.contains("node_modules")),
            "node_modules should be skipped"
        );
    }

    #[test]
    fn fallback_skips_hidden_dirs() {
        let dir = setup_dir();
        fs::create_dir_all(dir.path().join(".hidden/sub")).unwrap();
        fs::write(dir.path().join(".hidden/sub/package.json"), "{}").unwrap();

        let (members, _) = scan_for_subprojects(dir.path());
        assert!(members.is_empty(), "hidden dirs should be skipped");
    }

    #[cfg(unix)]
    #[test]
    fn fallback_skips_symlinks() {
        let dir = setup_dir();
        let target = setup_dir();
        fs::write(target.path().join("package.json"), "{}").unwrap();

        std::os::unix::fs::symlink(target.path(), dir.path().join("linked")).unwrap();

        let (members, _) = scan_for_subprojects(dir.path());
        assert!(
            !members.iter().any(|m| m.relative_path.contains("linked")),
            "symlinks should be skipped in fallback"
        );
    }

    // ── Recursive detection tests ───────────────────────────────────

    #[test]
    fn recursive_detects_monorepo_ecosystems() {
        let dir = setup_dir();
        // Root package.json with workspace config and vite dependency (triggers AllowLocalhostAny)
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"mono","workspaces":["apps/*"],"devDependencies":{"vite":"^5"}}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("apps/backend")).unwrap();
        fs::write(
            dir.path().join("apps/backend/Cargo.toml"),
            "[package]\nname = \"backend\"\n",
        )
        .unwrap();

        let report = detect_project_recursive(dir.path());

        assert!(
            report.detections.iter().any(|d| d.name.contains("Node")),
            "root should detect Node"
        );
        assert_eq!(report.workspace_members.len(), 1);
        assert!(
            report.workspace_members[0]
                .detections
                .iter()
                .any(|d| d.name.contains("Rust")),
            "workspace member should detect Rust"
        );
        assert!(
            !report.suggestions.is_empty(),
            "vite should generate suggestions"
        );
        assert!(
            !report.provenance.is_empty(),
            "provenance should track suggestion origins"
        );
    }

    #[test]
    fn recursive_falls_back_to_heuristic() {
        let dir = setup_dir();
        fs::create_dir_all(dir.path().join("services/api")).unwrap();
        fs::write(
            dir.path().join("services/api/Cargo.toml"),
            "[package]\nname = \"api\"\n",
        )
        .unwrap();

        let report = detect_project_recursive(dir.path());
        assert!(
            !report.workspace_members.is_empty(),
            "fallback should find subprojects"
        );
        assert!(
            report.workspace_members[0].source == WorkspaceSource::Fallback,
            "should be marked as fallback"
        );
    }
}
