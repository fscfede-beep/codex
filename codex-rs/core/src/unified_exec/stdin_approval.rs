//! Reviews terminal input against retained launch permissions and current policy.
//! Permission snapshots stay host-owned; neither an earlier approval nor a policy
//! change alters the sandbox of an already-running process. Native launches keep
//! their configured Windows sandbox selection; executor launches use executor defaults.

use super::ProcessEntry;
use super::UnifiedExecContext;
use super::UnifiedExecError;
use crate::config::NetworkProxySpec;
use crate::session::turn_context::TurnContext;
use crate::session::turn_context::TurnEnvironment;
use crate::tools::sandboxing::ApprovalAction;
use crate::tools::sandboxing::ToolError;
use crate::windows_sandbox::windows_sandbox_level_for_legacy_checks;
use codex_features::Feature;
use codex_file_system::FileSystemSandboxContext;
use codex_network_proxy::EnvironmentNetworkPolicy;
use codex_protocol::models::AdditionalPermissionProfile;
use codex_protocol::models::PermissionProfile;
use codex_protocol::models::SandboxPermissions;
use codex_protocol::permissions::NetworkSandboxPolicy;
use codex_sandboxing::policy_transforms::effective_permission_profile;
use codex_sandboxing::policy_transforms::merge_permission_profiles;
use codex_shell_command::DangerousCommandPlatform;
use codex_shell_command::is_destructive_interactive_input;

#[derive(Clone, Copy)]
pub(crate) enum TerminalSandboxSource {
    Native,
    Executor,
}

pub(crate) struct TerminalPermissions {
    policy: TerminalPolicy,
    sandbox_source: TerminalSandboxSource,
    launch_permissions: SandboxPermissions,
    additional_permissions: Option<AdditionalPermissionProfile>,
    internal_permissions: Option<AdditionalPermissionProfile>,
}

/// Host-owned launch settings. Never serialize these into approval messages.
#[derive(PartialEq, Eq)]
struct TerminalPolicy {
    sandbox: FileSystemSandboxContext,
    environment_network: Option<EnvironmentNetworkPolicy>,
    controller_network: Option<NetworkProxySpec>,
    controller_proxy: bool,
}

impl TerminalPolicy {
    fn capture(
        environment: &TurnEnvironment,
        turn: &TurnContext,
        sandbox_source: TerminalSandboxSource,
        additional_permissions: Option<AdditionalPermissionProfile>,
    ) -> Self {
        let mut sandbox = environment.sandbox_context(additional_permissions);
        if matches!(sandbox_source, TerminalSandboxSource::Native)
            && windows_sandbox_level_for_legacy_checks(
                environment.config().windows_sandbox_type,
                environment.config().windows_sandbox_level,
            ) == codex_protocol::config_types::WindowsSandboxLevel::Disabled
        {
            // The filesystem helper applies executor defaults, but native process
            // launches honor Disabled. Preserve it so later enablement is detected.
            sandbox.windows_sandbox_selection =
                codex_protocol::config_types::WindowsSandboxLevel::Disabled.into();
        }
        Self {
            sandbox,
            environment_network: environment.config().network_policy.clone(),
            controller_network: turn.config.permissions.network.clone(),
            controller_proxy: turn.network.is_some(),
        }
    }

    fn file_system_context(&self) -> FileSystemSandboxContext {
        let mut context = self.sandbox.clone();
        // Network changes require review, not rejection for denied-read drift.
        if let PermissionProfile::Managed { network, .. } = &mut context.permissions {
            *network = NetworkSandboxPolicy::Restricted;
        }
        context
    }
}

impl TerminalPermissions {
    pub(crate) fn for_launch(
        environment: &TurnEnvironment,
        turn: &TurnContext,
        sandbox_source: TerminalSandboxSource,
        launch_permissions: SandboxPermissions,
        additional_permissions: Option<&AdditionalPermissionProfile>,
        internal_permissions: Option<&AdditionalPermissionProfile>,
    ) -> Self {
        Self {
            policy: TerminalPolicy::capture(
                environment,
                turn,
                sandbox_source,
                merge_permission_profiles(additional_permissions, internal_permissions),
            ),
            sandbox_source,
            // A bypass is a property of the successful attempt, not a difference
            // between settings: a full-access environment can still bypass a proxy.
            launch_permissions,
            additional_permissions: additional_permissions.cloned(),
            internal_permissions: internal_permissions.cloned(),
        }
    }

    /// Compares launch policy with current policy including retained grants,
    /// without reading turn state or touching a process.
    fn review_requirement(
        &self,
        current: &TerminalPolicy,
        baseline: &PermissionProfile,
    ) -> Result<SandboxPermissions, &'static str> {
        let bypassed = self.launch_permissions.requires_escalated_permissions();
        // Approval cannot retrofit denied reads onto a running process. Unless
        // its sandbox still matches, start a new terminal under the current policy.
        if baseline
            .file_system_sandbox_policy()
            .has_denied_read_restrictions()
            && (bypassed || self.policy.file_system_context() != current.file_system_context())
        {
            return Err(
                "this terminal cannot enforce the current denied-read restrictions; start a new terminal",
            );
        }
        // Once the retained settings match, only the baseline permissions can differ.
        Ok(if bypassed || &self.policy != current {
            SandboxPermissions::RequireEscalated
        } else if self.policy.sandbox.permissions
            == effective_permission_profile(baseline, /*additional_permissions*/ None)
        {
            SandboxPermissions::UseDefault
        } else {
            SandboxPermissions::WithAdditionalPermissions
        })
    }

    fn approval_reason(
        &self,
        sandbox_permissions: SandboxPermissions,
        destructive_input: bool,
    ) -> Result<String, serde_json::Error> {
        let authority = if self.launch_permissions.requires_escalated_permissions() {
            "This terminal was launched outside the sandbox, bypassing any managed network proxy."
        } else if self.policy.sandbox.permissions == PermissionProfile::Disabled {
            "This terminal runs without a filesystem sandbox."
        } else {
            match sandbox_permissions {
                SandboxPermissions::UseDefault => "This terminal uses the current permissions.",
                SandboxPermissions::WithAdditionalPermissions => {
                    "This terminal retains additional permissions."
                }
                SandboxPermissions::RequireEscalated => {
                    "This terminal retains sandbox or network settings that differ from the current permissions."
                }
            }
        };
        let mut reason = if destructive_input {
            format!(
                "Send input to an existing terminal. This input is classified as potentially destructive and requires fresh user approval. {authority}"
            )
        } else {
            format!("Send input to an existing terminal. {authority}")
        };
        if self.internal_permissions.is_some() {
            reason.push_str(" It also has an internal filesystem grant.");
        }
        reason.push_str(" The cwd is its launch directory; the terminal's current directory and state may have changed.");
        if let Some(grants) = &self.additional_permissions {
            // Stable reason text also reaches clients that strip the experimental
            // additionalPermissions field. Internal paths never enter this text.
            reason.push_str(&format!(
                " Retained grants: {}.",
                serde_json::to_string(grants)?
            ));
        }
        Ok(reason)
    }
}

const MAX_PENDING_STDIN_LINE_BYTES: usize = 16 * 1024;

pub(super) fn assemble_pending_stdin(pending: &str, input: &str) -> (String, String, bool) {
    let mut completed_lines: Vec<String> = Vec::new();
    let mut current_line = String::with_capacity(pending.len().saturating_add(input.len()));
    let mut overflowed = false;

    for ch in pending.chars().chain(input.chars()) {
        match ch {
            '\u{3}' | '\u{15}' => {
                current_line.clear();
            }
            '\u{8}' | '\u{7f}' => {
                current_line.pop();
            }
            '\r' | '\n' => {
                if !current_line.is_empty() {
                    completed_lines.push(std::mem::take(&mut current_line));
                }
            }
            _ => {
                if current_line.len().saturating_add(ch.len_utf8()) <= MAX_PENDING_STDIN_LINE_BYTES
                {
                    current_line.push(ch);
                } else {
                    overflowed = true;
                }
            }
        }
    }

    let next_pending = current_line.clone();
    if !current_line.is_empty() {
        completed_lines.push(current_line);
    }
    (completed_lines.join("\n"), next_pending, overflowed)
}

impl ProcessEntry {
    pub(super) fn stdin_approval(
        &self,
        context: &UnifiedExecContext,
        input: &str,
        strict_auto_review: bool,
    ) -> Result<(Option<(ApprovalAction, String)>, String), UnifiedExecError> {
        if input.is_empty() || (!self.tty && input == "\u{3}") {
            return Ok((None, self.pending_stdin_line.clone()));
        }

        let input_is_control_only = input.chars().all(char::is_control);
        let filesystem_is_unrestricted = self
            .permissions
            .policy
            .sandbox
            .permissions
            .file_system_sandbox_policy()
            .has_full_disk_write_access_for_convention(self.cwd.infer_path_convention());
        let unrestricted_terminal = self.permissions.policy.sandbox.permissions
            == PermissionProfile::Disabled
            || self
                .permissions
                .launch_permissions
                .requires_escalated_permissions()
            || filesystem_is_unrestricted;

        // A terminal with unrestricted filesystem write authority is an interactive command channel.
        // Non-empty text can introduce arbitrary new commands after the original approval, even
        // when a network-only sandbox remains active. Require a new command invocation so the full
        // command can be reviewed under fresh execution policy.
        if unrestricted_terminal && !input_is_control_only {
            return Err(approval_error(
                "non-empty input to an unrestricted terminal is disabled; start a new terminal so the full command can be reviewed",
            ));
        }

        let platform = match self.cwd.infer_path_convention() {
            Some(codex_utils_path_uri::PathConvention::Windows) => {
                DangerousCommandPlatform::Windows
            }
            _ => DangerousCommandPlatform::Posix,
        };
        let (assembled_input, next_pending, overflowed) =
            assemble_pending_stdin(&self.pending_stdin_line, input);
        let destructive_input = overflowed
            || is_destructive_interactive_input(input, platform)
            || is_destructive_interactive_input(&assembled_input, platform);

        if !destructive_input
            && !context
                .session
                .features()
                .enabled(Feature::WriteStdinApproval)
        {
            return Ok((None, next_pending));
        }
        let environment = context
            .step_context
            .environments
            .turn_environments()
            .find(|environment| environment.selection.environment_id == self.environment_id)
            .ok_or_else(|| {
                approval_error(
                    "cannot access the terminal's original environment; select it before retrying",
                )
            })?;
        let permissions = &self.permissions;
        let current = TerminalPolicy::capture(
            environment,
            &context.step_context.turn,
            permissions.sandbox_source,
            merge_permission_profiles(
                permissions.additional_permissions.as_ref(),
                permissions.internal_permissions.as_ref(),
            ),
        );
        let sandbox_permissions = permissions
            .review_requirement(&current, environment.permission_profile())
            .map_err(approval_error)?;
        if !destructive_input
            && sandbox_permissions == SandboxPermissions::UseDefault
            && !strict_auto_review
        {
            return Ok((None, next_pending));
        }
        // Manual approvals shell-quote the input, which cannot preserve NUL bytes.
        if input.contains('\0') {
            return Err(approval_error(
                "terminal input contains a NUL byte and cannot be reviewed safely",
            ));
        }
        let reason = permissions
            .approval_reason(sandbox_permissions, destructive_input)
            .map_err(approval_error)?;
        let reviewed_input = if destructive_input && !self.pending_stdin_line.is_empty() {
            assembled_input
        } else {
            input.to_string()
        };
        let action = ApprovalAction::WriteStdin {
            id: self.call_id.clone(),
            approval_id: context.call_id.clone(),
            environment_id: self.environment_id.clone(),
            process_id: self.process_id,
            input: reviewed_input,
            cwd: self.cwd.clone(),
            tty: self.tty,
            sandbox_permissions,
            additional_permissions: permissions.additional_permissions.clone(),
        };
        Ok((Some((action, reason)), next_pending))
    }
}

fn approval_error(reason: impl std::fmt::Display) -> UnifiedExecError {
    UnifiedExecError::StdinApproval(ToolError::Rejected(reason.to_string()))
}

#[cfg(test)]
#[path = "stdin_approval_tests.rs"]
mod tests;
