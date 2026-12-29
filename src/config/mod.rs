//! User configuration loaded from `~/.config/cplt/config.toml`.
//!
//! The config file is optional — cplt works without it.
//! CLI flags always override config values for scalar fields.
//! For list fields (allow/deny paths), CLI and config values are merged (union).
//!
//! Override config location with `CPLT_CONFIG` env var.

mod display;
mod editing;
mod error;
mod loading;
mod local;
mod managed;
mod path;
mod registry;
mod repo;
mod types;
mod validation;

// Re-export public API
pub use display::{
    RepoLayer, display_config, explain_all, explain_key, get_config_value, key_json,
    localhost_any_ignored_suffix,
};
pub use editing::{
    ConfigSetOp, append_value_in_doc, array_entries_in_doc, get_value_from_doc,
    home_scope_write_reason, remove_array_element_in_doc, security_confirmation, set_value_in_doc,
    unset_value_in_doc, validate_global_document, write_document_atomically,
    write_repo_document_atomically,
};
pub use error::{ConfigError, IN_SANDBOX_HINT, is_absent};
pub use loading::{exec_tool_dir_warning, repo_proposal_refusals, repo_proposal_refusals_targets};
pub use local::{
    is_local_path_key, linked_identities, list_local, load_local, local_dir, local_path,
    local_write_path, parse_local_doc, remove_repo_dir, remove_repo_dir_keyed, resolve_path_entry,
    resolve_path_entry_for_removal, set_linked_identity, stamp_local_header,
    validate_local_document,
};
pub use managed::{
    MANAGED_CONFIG_ENV, ManagedConfig, ManagedSnapshot, TRUSTED_DIR, UNSETTLED_MANAGED_WARNING,
    account_home, load_managed, load_managed_from,
};
pub(crate) use path::MAXSYMLINKS;
pub(crate) use path::lexically_normalized;
pub(crate) use path::strip_nofollow;
pub use path::{
    CustomConfigVerdict, allow_path_credential_hop, approval_dirs, approval_file,
    classify_custom_config, collapse_tilde, config_dir, config_path, credential_hop_message,
    default_config_contents, expand_tilde, find_approval_file, xdg_config_root,
};
pub use path::{
    NOFOLLOW_LINK_MESSAGE, canonicalize_deepest, canonicalize_strict, is_display_unsafe,
    nofollow_names_symlink, repo_path_spelled, resolve_repo_path,
};
pub use registry::{
    BOOL_KEYS, BoolKeyRow, ConfigKeyInfo, ConfigLayer, ConfigValueType, all_config_keys, bool_key,
    layer_only_flag, lookup_key,
};
pub use repo::{
    PROPOSE_BOOLS, ProposeBoolRow, RepoKeyTarget, repo_key_rejection_reason, repo_key_target,
    set_repo_value_in_doc,
};
pub use types::{
    AllowConfig, BlocklistSource, CliFlags, Config, DenyConfig, EnforcementMode, FeatureToggle,
    GhGuardConfig, GhGuardPolicy, GitGuardConfig, GitGuardPolicy, GitPushRule, LoadedConfig,
    Preset, ProxyConfig, RepoGrant, RepoSummaryRow, Resolved, ResolvedPushRule, SandboxConfig,
    SubscriptionsConfig, UnknownCommandPolicy,
};
pub(crate) use validation::validate_gh_host;
pub use validation::{
    ConfigDiagnostic, DiagnosticLevel, strict_cache_grant_refusals, validate_config,
};
