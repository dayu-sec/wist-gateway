//! 管理面 API 错误的**稳定 code 词表**（设计 `foundation/error-handling-system.md` §6.3）。
//!
//! 这里是所有 `{ "error": { "code": … } }` 响应里 `code` 的**唯一来源**：调用点只引用本模块常量，
//! 不再各写字符串字面量，避免改名时漏改、或两处漂移。`code` 是对外契约（前端按它分支），因此
//! **重命名 / 删除属破坏性变更**，需同步前端与文档；新增则向后兼容。
//!
//! 命名约定：`snake_case`，按**域**加前缀（`agent_` / `rollout_` / `work_` / `install_package_` …），
//! 便于按域检索。词表之外的字符串不应出现在 `ApiError` 的 `code` 位置。
//!
//! 相关：`wist_shared::protocol` 里的 `ProtocolErrorEnvelope` 是承载它跨进程的 wire 类型。

// 词表按字母序排列，便于查找与去重。用宏声明：常量与测试用的 `ALL` 出自同一份清单，不会漂移。
macro_rules! codes {
    ($($name:ident => $value:literal),* $(,)?) => {
        $(pub const $name: &str = $value;)*

        /// 词表全部取值（仅测试用；供唯一性 / 命名校验）。
        #[cfg(test)]
        pub(crate) const ALL: &[&str] = &[$($value),*];
    };
}

codes! {
    ACTION_PLAN_CAPABILITY_MISSING => "action_plan_capability_missing",
    ACTION_RESULT_NOT_FOUND => "action_result_not_found",
    ACTION_RESULT_STORE_FAILED => "action_result_store_failed",
    ACTION_PLAN_CAPABILITY_UNKNOWN => "action_plan_capability_unknown",
    ACTION_PLAN_INVALID => "action_plan_invalid",
    ACTION_PLAN_TARGET_MISMATCH => "action_plan_target_mismatch",
    ACTION_PLAN_TARGET_UNKNOWN => "action_plan_target_unknown",
    ADMIN_CREDENTIAL_EXPIRED => "admin_credential_expired",
    ADMIN_CREDENTIAL_REVOKED => "admin_credential_revoked",
    ADMIN_ROLE_REQUIRED => "admin_role_required",
    APPROVAL_ALREADY_ISSUED => "approval_already_issued",
    APPROVAL_CLOSED => "approval_closed",
    APPROVAL_EXPIRED => "approval_expired",
    APPROVAL_EXTERNAL_REQUIRED => "approval_external_required",
    APPROVAL_INCOMPLETE => "approval_incomplete",
    APPROVAL_LOAD_FAILED => "approval_load_failed",
    APPROVAL_MISMATCH => "approval_mismatch",
    APPROVAL_NOT_FOUND => "approval_not_found",
    APPROVAL_NOT_ISSUED => "approval_not_issued",
    APPROVAL_NOT_REQUIRED => "approval_not_required",
    APPROVAL_POLICY_UNSUPPORTED => "approval_policy_unsupported",
    APPROVAL_RISK_MISMATCH => "approval_risk_mismatch",
    APPROVAL_STORE_FAILED => "approval_store_failed",
    APPROVER_KEY_INVALID => "approver_key_invalid",
    APPROVER_PACKAGE_UNAVAILABLE => "approver_package_unavailable",
    APPROVER_PACKAGE_LOOPBACK_ONLY => "approver_package_loopback_only",
    APPROVER_KEY_NOT_FOUND => "approver_key_not_found",
    APPROVER_KEY_REVOKED => "approver_key_revoked",
    APPROVER_KEY_STORE_FAILED => "approver_key_store_failed",
    APPROVER_KEY_UNKNOWN => "approver_key_unknown",
    APPROVER_KEY_UNREGISTERED => "approver_key_unregistered",
    ATTESTATION_INVALID => "attestation_invalid",
    ATTESTATION_SIGNATURE_INVALID => "attestation_signature_invalid",
    ATLAS_SNAPSHOT_DIGEST_MISMATCH => "atlas_snapshot_digest_mismatch",
    ATLAS_SNAPSHOT_EMPTY => "atlas_snapshot_empty",
    ATLAS_SNAPSHOT_KIND_INVALID => "atlas_snapshot_kind_invalid",
    ATLAS_SNAPSHOT_LOOPBACK_ONLY => "atlas_snapshot_loopback_only",
    ATLAS_SNAPSHOT_NOT_FOUND => "atlas_snapshot_not_found",
    ATLAS_SNAPSHOT_STORE_FAILED => "atlas_snapshot_store_failed",
    ATLAS_SNAPSHOT_TOO_LARGE => "atlas_snapshot_too_large",
    BASELINE_CONTENT_INVALID => "baseline_content_invalid",
    BASELINE_MANIFEST_INVALID => "baseline_manifest_invalid",
    BASELINE_PACKAGE_LOOPBACK_ONLY => "baseline_package_loopback_only",
    BASELINE_PACKAGE_NOT_FOUND => "baseline_package_not_found",
    BASELINE_SHA256_MISMATCH => "baseline_sha256_mismatch",
    BASELINE_SIGNATURE_INVALID => "baseline_signature_invalid",
    BASELINE_SIGNING_KEY_MISSING => "baseline_signing_key_missing",
    BASELINE_SOURCE_INVALID => "baseline_source_invalid",
    BASELINE_SOURCE_UNAVAILABLE => "baseline_source_unavailable",
    BASELINE_STORE_FAILED => "baseline_store_failed",
    BASELINE_TRUST_ANCHOR_INVALID => "baseline_trust_anchor_invalid",
    BASELINE_TRUST_ANCHOR_LOOPBACK_ONLY => "baseline_trust_anchor_loopback_only",
    PLAN_CHANGED_SINCE_APPROVAL => "plan_changed_since_approval",
    PLAN_DIGEST_MISMATCH => "plan_digest_mismatch",
    PLAN_SIGNING_UNAVAILABLE => "plan_signing_unavailable",
    ADVERTISE_URL_INVALID => "advertise_url_invalid",
    ADVERTISE_URL_STORE_FAILED => "advertise_url_store_failed",
    ADVERTISE_URL_UNAVAILABLE => "advertise_url_unavailable",
    AGENT_CERTIFICATE_AUTHORITY_UNCONFIGURED => "agent_certificate_authority_unconfigured",
    AGENT_CERTIFICATE_INVALID => "agent_certificate_invalid",
    AGENT_CLASSIFICATION_STORE_FAILED => "agent_classification_store_failed",
    AGENT_CLASSIFICATION_UNAVAILABLE => "agent_classification_unavailable",
    AGENT_CREDENTIAL_NOT_FOUND => "agent_credential_not_found",
    AGENT_CREDENTIAL_REVOKE_FAILED => "agent_credential_revoke_failed",
    AGENT_DELETE_FAILED => "agent_delete_failed",
    AGENT_COMMAND_LOAD_FAILED => "agent_command_load_failed",
    AGENT_COMMAND_STORE_FAILED => "agent_command_store_failed",
    AGENT_FACT_SUMMARY_LOAD_FAILED => "agent_fact_summary_load_failed",
    AGENT_FACT_SUMMARY_STORE_FAILED => "agent_fact_summary_store_failed",
    AGENT_FACT_SUMMARY_UNAVAILABLE => "agent_fact_summary_unavailable",
    AGENT_INSTALL_POLICY_INVALID => "agent_install_policy_invalid",
    AGENT_INSTALL_POLICY_STORE_FAILED => "agent_install_policy_store_failed",
    AGENT_INSTALL_POLICY_UNAVAILABLE => "agent_install_policy_unavailable",
    AGENT_NOT_FOUND => "agent_not_found",
    AGENT_ONLINE => "agent_online",
    AGENT_PACKAGE_COPY_MISSING => "agent_package_copy_missing",
    AGENT_PACKAGE_HISTORY_LOAD_FAILED => "agent_package_history_load_failed",
    AGENT_PACKAGE_LOOPBACK_ONLY => "agent_package_loopback_only",
    KNOWLEDGE_PACKAGE_LOOPBACK_ONLY => "knowledge_package_loopback_only",
    KNOWLEDGE_PACKAGE_INCOMPATIBLE => "knowledge_package_incompatible",
    KEY_SERVICE_APPROVAL_PENDING => "key_service_approval_pending",
    KEY_SERVICE_GRANT_REQUEST_INVALID => "key_service_grant_request_invalid",
    KEY_SERVICE_GRANT_STORE_FAILED => "key_service_grant_store_failed",
    KEY_SERVICE_UNAVAILABLE => "key_service_unavailable",
    AGENT_PACKAGE_NOT_CONFIGURED => "agent_package_not_configured",
    AGENT_PACKAGE_NOT_FOUND => "agent_package_not_found",
    AGENT_PACKAGE_READ_FAILED => "agent_package_read_failed",
    AGENT_REGISTRATION_MISSING_AFTER_REBUILD => "agent_registration_missing_after_rebuild",
    AGENT_REVOCATION_LIFT_FAILED => "agent_revocation_lift_failed",
    AGENT_REVOCATION_LIST_FAILED => "agent_revocation_list_failed",
    AGENT_REVOCATION_NOT_FOUND => "agent_revocation_not_found",
    AGENT_REVOCATION_UNAVAILABLE => "agent_revocation_unavailable",
    AGENT_REVOKE_FAILED => "agent_revoke_failed",
    AGENT_STATUS_UPDATE_FAILED => "agent_status_update_failed",
    AGENT_STORE_UNAVAILABLE => "agent_store_unavailable",
    AGENT_UPLINK_GRANT_BUILD_FAILED => "agent_uplink_grant_build_failed",
    AGENT_UPLINK_INVALID => "agent_uplink_invalid",
    AGENT_UPLINK_STORE_FAILED => "agent_uplink_store_failed",
    AGENT_UPLINK_UNAVAILABLE => "agent_uplink_unavailable",
    INVESTIGATION_BAD_PARAMS => "investigation_bad_params",
    INVESTIGATION_COMMAND_CONFLICT => "investigation_command_conflict",
    INVESTIGATION_IN_FLIGHT => "investigation_in_flight",
    INVESTIGATION_NOT_ALLOWED => "investigation_not_allowed",
    INVESTIGATION_NOT_GRANTED => "investigation_not_granted",
    INVESTIGATION_GRANT_STORE_FAILED => "investigation_grant_store_failed",
    INVESTIGATION_QUOTA_EXCEEDED => "investigation_quota_exceeded",
    INVESTIGATION_REPORT_NOT_FOUND => "investigation_report_not_found",
    INVESTIGATION_UNKNOWN_TOPIC => "investigation_unknown_topic",
    INVESTIGATION_TOPIC_MOVED => "investigation_topic_moved",
    INVESTIGATION_UNSUPPORTED => "investigation_unsupported",
    FACT_EXTRACTION_BAD_PARAMS => "fact_extraction_bad_params",
    FACT_EXTRACTION_UNSUPPORTED => "fact_extraction_unsupported",
    SELF_CHECK_UNSUPPORTED => "self_check_unsupported",
    WATCH_FLOW_BAD_PARAMS => "watch_flow_bad_params",
    WATCH_FLOW_UNSUPPORTED => "watch_flow_unsupported",
    SELF_CHECK_BAD_PARAMS => "self_check_bad_params",
    GATEWAY_AGENT_CHANNEL_LOOPBACK_ONLY => "gateway_agent_channel_loopback_only",
    BATCH_INSTALL_CODE_REVOKE_FAILED => "batch_install_code_revoke_failed",
    BOOTSTRAP_TOKEN_INVALID => "bootstrap_token_invalid",
    BOOTSTRAP_TOKEN_REQUIRED => "bootstrap_token_required",
    CERTIFICATE_MISMATCH => "certificate_mismatch",
    CERTIFICATE_REQUIRED => "certificate_required",
    CERTIFICATE_REVOKED => "certificate_revoked",
    CLASSIFICATION_REQUIRES_FACT_SUMMARY => "classification_requires_fact_summary",
    COLLECTION_CONTENT_UNAVAILABLE => "collection_content_unavailable",
    COLLECTION_FACES_UNAVAILABLE => "collection_faces_unavailable",
    COLLECTION_SETTINGS_UNAVAILABLE => "collection_settings_unavailable",
    COLLECTION_SENSITIVITY_OVERRIDE_INVALID => "collection_sensitivity_override_invalid",
    COLLECTION_SENSITIVITY_OVERRIDE_UNAVAILABLE => "collection_sensitivity_override_unavailable",
    EXPOSURE_SETTINGS_INVALID => "exposure_settings_invalid",
    EXPOSURE_SETTINGS_UNAVAILABLE => "exposure_settings_unavailable",
    LIGHT_SETTINGS_UNAVAILABLE => "light_settings_unavailable",
    COS_PATH_REQUIRED => "cos_path_required",
    COS_RESOLVE_FAILED => "cos_resolve_failed",
    CREDENTIAL_ID_GENERATION_FAILED => "credential_id_generation_failed",
    CREDENTIAL_RENEWAL_FAILED => "credential_renewal_failed",
    CREDENTIAL_REQUIRED => "credential_required",
    CUSTOM_LOG_SOURCE_INVALID => "custom_log_source_invalid",
    CUSTOM_LOG_SOURCE_NOT_FOUND => "custom_log_source_not_found",
    CUSTOM_LOG_SOURCE_STORE_FAILED => "custom_log_source_store_failed",
    CUSTOM_LOG_SOURCE_UNAVAILABLE => "custom_log_source_unavailable",
    CUSTOM_LOG_SOURCE_UNSUPPORTED => "custom_log_source_unsupported",
    FILE_METRIC_SOURCE_INVALID => "file_metric_source_invalid",
    FILE_METRIC_SOURCE_NOT_FOUND => "file_metric_source_not_found",
    FILE_METRIC_SOURCE_STORE_FAILED => "file_metric_source_store_failed",
    FILE_METRIC_SOURCE_UNAVAILABLE => "file_metric_source_unavailable",
    DATA_PLANE_FILE_NOT_FOUND => "data_plane_file_not_found",
    DATA_PLANE_FILE_NOT_TEXT => "data_plane_file_not_text",
    DATA_PLANE_PATH_INVALID => "data_plane_path_invalid",
    DATA_PLANE_READ_FAILED => "data_plane_read_failed",
    DATA_PLANE_UNAVAILABLE => "data_plane_unavailable",
    DIR => "dir",
    DISCOVERY_POLICY_TABLE_UNCONFIGURED => "discovery_policy_table_unconfigured",
    GATEWAY_AGENTS_LOOPBACK_ONLY => "gateway_agents_loopback_only",
    GATEWAY_INVESTIGATION_LOOPBACK_ONLY => "gateway_investigation_loopback_only",
    GATEWAY_AGENTS_MISSING_GATEWAY_ID => "gateway_agents_missing_gateway_id",
    DISCOVERY_SNAPSHOT_GRANT_BUILD_FAILED => "discovery_snapshot_grant_build_failed",
    DISCOVERY_SNAPSHOT_INVALID => "discovery_snapshot_invalid",
    DISCOVERY_SNAPSHOT_STORE_FAILED => "discovery_snapshot_store_failed",
    EMPTY_REFRESH_WHAT => "empty_refresh_what",
    GITHUB_RELEASE_RESOLVE_FAILED => "github_release_resolve_failed",
    HOST_METRICS_UNAVAILABLE => "host_metrics_unavailable",
    HUB_BASE_URL_INVALID => "hub_base_url_invalid",
    HUB_COMPONENT_INVALID => "hub_component_invalid",
    HUB_NOT_CONFIGURED => "hub_not_configured",
    HUB_RESOLVE_FAILED => "hub_resolve_failed",
    HUB_TOKEN_REQUIRED => "hub_token_required",
    INGEST_LOGS_TOO_MANY_RECORDS => "ingest_logs_too_many_records",
    INVALID_STATE => "invalid_state",
    INVALID_REQUEST_BODY => "invalid_request_body",
    INVALID_OPEN_DATA_BEARER_TOKEN => "invalid_open_data_bearer_token",
    INSTALL_CODE_ISSUE_FAILED => "install_code_issue_failed",
    INSTALL_PACKAGE_ADDRESS_INVALID => "install_package_address_invalid",
    INSTALL_PACKAGE_ADDRESS_STORE_FAILED => "install_package_address_store_failed",
    INSTALL_PACKAGE_ADDRESS_UNAVAILABLE => "install_package_address_unavailable",
    INSTALL_PACKAGE_ARTIFACTS_EMPTY => "install_package_artifacts_empty",
    INSTALL_PACKAGE_DIGEST_MISMATCH => "install_package_digest_mismatch",
    INSTALL_PACKAGE_HISTORY_STORE_FAILED => "install_package_history_store_failed",
    INSTALL_PACKAGE_HISTORY_UNAVAILABLE => "install_package_history_unavailable",
    INSTALL_PACKAGE_INCOMPATIBLE => "install_package_incompatible",
    INSTALL_PACKAGE_ORIGIN_INVALID => "install_package_origin_invalid",
    INSTALL_PACKAGE_PLATFORM_DUPLICATE => "install_package_platform_duplicate",
    INSTALL_PACKAGE_PLATFORM_MISMATCH => "install_package_platform_mismatch",
    INSTALL_PACKAGE_PLATFORM_REQUIRED => "install_package_platform_required",
    INSTALL_PACKAGE_SOURCE_UNAVAILABLE => "install_package_source_unavailable",
    INSTALL_PACKAGE_UNAVAILABLE => "install_package_unavailable",
    INVALID_ADMIN_BEARER_TOKEN => "invalid_admin_bearer_token",
    INVALID_AGENT_CREDENTIAL => "invalid_agent_credential",
    INVALID_AGENT_STATUS_REPORT => "invalid_agent_status_report",
    INVALID_CERTIFICATE_SIGNING_REQUEST => "invalid_certificate_signing_request",
    INVALID_CREDENTIAL_RENEWAL_REQUEST => "invalid_credential_renewal_request",
    INVALID_ATTESTATION_KEYS_POLL => "invalid_attestation_keys_poll",
    INVALID_DISCOVERY_POLICIES_POLL => "invalid_discovery_policies_poll",
    INVALID_DISCOVERY_SNAPSHOT_POLL => "invalid_discovery_snapshot_poll",
    INVALID_FACT_SUMMARY => "invalid_fact_summary",
    INVALID_FACT_SUMMARY_REPORT => "invalid_fact_summary_report",
    INVALID_LOG_SOURCE_REPORT => "invalid_log_source_report",
    INVALID_METRICS_LABELS_POLL => "invalid_metrics_labels_poll",
    INVALID_PREFLIGHT_REQUEST => "invalid_preflight_request",
    INVALID_SOURCE_SEARCH_POLICY_POLL => "invalid_source_search_policy_poll",
    INVALID_EXPORTER_POLICY_POLL => "invalid_exporter_policy_poll",
    INVALID_SERVER_SOFTWARE_POLL => "invalid_server_software_poll",
    INVALID_SECURITY_LIBRARIES_POLL => "invalid_security_libraries_poll",
    INVALID_GOVERNED_SOFTWARE_POLL => "invalid_governed_software_poll",
    INVALID_KNOWLEDGE_TABLES_POLL => "invalid_knowledge_tables_poll",
    INVALID_TOKEN => "invalid_token",
    INVALID_UPLINK_POLL => "invalid_uplink_poll",
    INVALID_WEAK_PASSWORD_DICTIONARY_POLL => "invalid_weak_password_dictionary_poll",
    WEAK_PASSWORD_DICTIONARY_LOOPBACK_ONLY => "weak_password_dictionary_loopback_only",
    WEAK_PASSWORD_DICTIONARY_INVALID => "weak_password_dictionary_invalid",
    INVALID_WORK_ACK => "invalid_work_ack",
    INVALID_WORK_POLL => "invalid_work_poll",
    INVALID_WORK_RESULT => "invalid_work_result",
    INVALID_WORK_RESULT_STATUS => "invalid_work_result_status",
    LINK_REQUEST_INVALID => "link_request_invalid",
    LINK_REQUEST_LOOPBACK_ONLY => "link_request_loopback_only",
    LINK_REQUEST_MISSING_TRUST_ANCHOR => "link_request_missing_trust_anchor",
    LINK_REQUEST_NOT_FOUND => "link_request_not_found",
    LINK_RESULT_INVALID_STATUS => "link_result_invalid_status",
    LIGHT_PROBE_RECORDS_UNAVAILABLE => "light_probe_records_unavailable",
    LIGHT_PROBE_RECORDS_UPSTREAM_FAILED => "light_probe_records_upstream_failed",
    LINK_RESULT_LOOPBACK_ONLY => "link_result_loopback_only",
    LINKD_STATUS_APPEND_FAILED => "linkd_status_append_failed",
    LINKD_STATUS_HISTORY_READ_FAILED => "linkd_status_history_read_failed",
    LINKD_STATUS_LOOPBACK_ONLY => "linkd_status_loopback_only",
    LINKD_STATUS_READ_FAILED => "linkd_status_read_failed",
    LOG_INGEST_APPEND_FAILED => "log_ingest_append_failed",
    LOG_SOURCE_INVALID => "log_source_invalid",
    LOG_SOURCE_UNAVAILABLE => "log_source_unavailable",
    LOGS_READ_FAILED => "logs_read_failed",
    MAINTENANCE_GRANT_INVALID => "maintenance_grant_invalid",
    MAINTENANCE_GRANT_NOT_FOUND => "maintenance_grant_not_found",
    MAINTENANCE_GRANT_STORE_FAILED => "maintenance_grant_store_failed",
    MACHINE_CLASS_NO_PLATFORM => "machine_class_no_platform",
    MACHINE_CLASS_PLATFORM_MISMATCH => "machine_class_platform_mismatch",
    FLOW_INTERFACE_INVALID => "flow_interface_invalid",
    FLOW_INTERFACE_STORE_FAILED => "flow_interface_store_failed",
    FLOW_INTERFACE_UNAVAILABLE => "flow_interface_unavailable",
    METRICS_LABELS_INVALID => "metrics_labels_invalid",
    METRICS_LABELS_STORE_FAILED => "metrics_labels_store_failed",
    METRICS_LABELS_UNAVAILABLE => "metrics_labels_unavailable",
    MISSING_ADMIN_BEARER_TOKEN => "missing_admin_bearer_token",
    MISSING_OPEN_DATA_BEARER_TOKEN => "missing_open_data_bearer_token",
    MISSING_CERTIFICATE_SIGNING_REQUEST => "missing_certificate_signing_request",
    MISSING_CREDENTIAL => "missing_credential",
    MISSING_PLATFORM => "missing_platform",
    NONE => "none",
    OPEN_DATA_API_DISABLED => "open_data_api_disabled",
    ONE_SHOT_WORK_LOAD_FAILED => "one_shot_work_load_failed",
    ONE_SHOT_WORK_STORE_FAILED => "one_shot_work_store_failed",
    ONE_SHOT_WORK_UNAVAILABLE => "one_shot_work_unavailable",
    PACKAGE => "package",
    PACKAGE_CONTENT_INVALID => "package_content_invalid",
    PACKAGE_INCOMPATIBLE => "package_incompatible",
    PACKAGE_MANIFEST_INCONSISTENT => "package_manifest_inconsistent",
    PACKAGE_MATURITY_NOT_ALLOWED => "package_maturity_not_allowed",
    PACKAGE_NOT_FOUND => "package_not_found",
    PACKAGE_SHA256_MISMATCH => "package_sha256_mismatch",
    PACKAGE_SIGNATURE_INVALID => "package_signature_invalid",
    PACKAGE_SOURCE_INVALID => "package_source_invalid",
    PACKAGE_SOURCE_UNAVAILABLE => "package_source_unavailable",
    PACKAGE_STORE_FAILED => "package_store_failed",
    PREFLIGHT_UNAVAILABLE => "preflight_unavailable",
    PURPOSE_COVERAGE_UNAVAILABLE => "purpose_coverage_unavailable",
    PURPOSE_SUGGESTION_UNAVAILABLE => "purpose_suggestion_unavailable",
    RELEASE_URL_REQUIRED => "release_url_required",
    RESPONSE_GRANT_EXPIRED => "response_grant_expired",
    RESPONSE_GRANT_INSUFFICIENT => "response_grant_insufficient",
    RESPONSE_GRANT_INVALID => "response_grant_invalid",
    RESPONSE_GRANT_MISSING => "response_grant_missing",
    RESPONSE_GRANT_NOT_YET_VALID => "response_grant_not_yet_valid",
    RESPONSE_GRANT_REVOKED => "response_grant_revoked",
    RESPONSE_GRANT_STORE_FAILED => "response_grant_store_failed",
    ROLLOUT_ACTION_REQUIRED => "rollout_action_required",
    ROLLOUT_ADVANCE_BLOCKED => "rollout_advance_blocked",
    ROLLOUT_AGENT_LIST_FAILED => "rollout_agent_list_failed",
    ROLLOUT_DEADLINE_INVALID => "rollout_deadline_invalid",
    ROLLOUT_ENTRY_LIST_FAILED => "rollout_entry_list_failed",
    ROLLOUT_NO_FAILED_TARGET => "rollout_no_failed_target",
    ROLLOUT_PACKAGE_LIST_FAILED => "rollout_package_list_failed",
    ROLLOUT_PACKAGE_INCOMPATIBLE => "rollout_package_incompatible",
    ROLLOUT_PACKAGE_NOT_FOUND => "rollout_package_not_found",
    ROLLOUT_PHASES_INVALID => "rollout_phases_invalid",
    ROLLOUT_PLAN_CONFLICT => "rollout_plan_conflict",
    ROLLOUT_PLAN_ENTRY_STORE_FAILED => "rollout_plan_entry_store_failed",
    ROLLOUT_PLAN_LIST_FAILED => "rollout_plan_list_failed",
    ROLLOUT_PLAN_LOAD_FAILED => "rollout_plan_load_failed",
    ROLLOUT_PLAN_NOT_FOUND => "rollout_plan_not_found",
    ROLLOUT_PLAN_SPEC_INVALID => "rollout_plan_spec_invalid",
    ROLLOUT_PLAN_STORE_FAILED => "rollout_plan_store_failed",
    ROLLOUT_PLATFORM_STORE_FAILED => "rollout_platform_store_failed",
    ROLLOUT_PLATFORM_UNAVAILABLE => "rollout_platform_unavailable",
    ROLLOUT_SPEC_REQUIRED => "rollout_spec_required",
    ROLLOUT_TIMEOUT_INVALID => "rollout_timeout_invalid",
    ROLLOUT_UNKNOWN_TARGETS => "rollout_unknown_targets",
    ROLLOUT_UPGRADE_SPEC_INVALID => "rollout_upgrade_spec_invalid",
    ROLLOUT_VERSION_INCOMPLETE => "rollout_version_incomplete",
    ROLLOUT_WORK_CANCEL_FAILED => "rollout_work_cancel_failed",
    ROLLOUT_WORK_SEQUENCE_FAILED => "rollout_work_sequence_failed",
    ROLLOUT_WORK_STORE_FAILED => "rollout_work_store_failed",
    SELF_STATE_LOOPBACK_ONLY => "self_state_loopback_only",
    SELF_STATE_MISSING_GATEWAY_ID => "self_state_missing_gateway_id",
    SHA256_REQUIRED => "sha256_required",
    STANDING_WORK_LOAD_FAILED => "standing_work_load_failed",
    STANDING_WORK_STORE_FAILED => "standing_work_store_failed",
    STANDING_WORK_UNAVAILABLE => "standing_work_unavailable",
    UNKNOWN_MACHINE_CLASS => "unknown_machine_class",
    UNKNOWN_PLATFORM => "unknown_platform",
    UNKNOWN_REFRESH_SOURCE => "unknown_refresh_source",
    UNKNOWN_WORK_KIND => "unknown_work_kind",
    UNSUPPORTED_CREDENTIAL_REQUEST => "unsupported_credential_request",
    VOCABULARY_NOT_APPEND_ONLY => "vocabulary_not_append_only",
    WORK_ACK_STORE_FAILED => "work_ack_store_failed",
    WORK_ACK_UNAVAILABLE => "work_ack_unavailable",
    WORK_ACTION_REQUIRED => "work_action_required",
    WORK_AGENT_UNCLASSIFIED => "work_agent_unclassified",
    WORK_ALREADY_REVOKED => "work_already_revoked",
    WORK_ALREADY_TERMINAL => "work_already_terminal",
    WORK_BAD_REQUEST => "work_bad_request",
    WORK_CONFLICT => "work_conflict",
    WORK_DEADLINE_INVALID => "work_deadline_invalid",
    WORK_DEADLINE_REQUIRED => "work_deadline_required",
    WORK_FAMILY_REQUIRED => "work_family_required",
    WORK_GRANT_BUILD_FAILED => "work_grant_build_failed",
    WORK_NOT_ACTIVE => "work_not_active",
    WORK_NOT_FOUND => "work_not_found",
    WORK_NOT_PAUSED => "work_not_paused",
    WORK_RESULT_STORE_FAILED => "work_result_store_failed",
    WORK_RESULT_UNAVAILABLE => "work_result_unavailable",
    WORK_SCHEDULED_AT_INVALID => "work_scheduled_at_invalid",
    WORK_SEQUENCE_BUMP_FAILED => "work_sequence_bump_failed",
    WORK_SEQUENCE_UNAVAILABLE => "work_sequence_unavailable",
    WORK_SPEC_REQUIRED => "work_spec_required",
    WORK_SPEC_UNDERIVABLE => "work_spec_underivable",
    WORK_TIMEOUT_INVALID => "work_timeout_invalid",
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::baseline::BaselineRecordError;
    use crate::app::knowledge::KnowledgeRecordError;

    /// 契约关键码：钉住取值（前端 / gwlinkd / agentd 按它分支，改名即破坏）。
    #[test]
    fn contract_critical_codes_are_stable() {
        assert_eq!(AGENT_NOT_FOUND, "agent_not_found");
        assert_eq!(AGENT_ONLINE, "agent_online");
        assert_eq!(CERTIFICATE_REQUIRED, "certificate_required");
        assert_eq!(INSTALL_PACKAGE_UNAVAILABLE, "install_package_unavailable");
        assert_eq!(INVALID_UPLINK_POLL, "invalid_uplink_poll");
        assert_eq!(PACKAGE_SOURCE_INVALID, "package_source_invalid");
        assert_eq!(PACKAGE_NOT_FOUND, "package_not_found");
    }

    /// 词表自身：全是非空 `snake_case`，且取值互不重复。
    #[test]
    fn every_code_is_nonempty_snake_case_and_unique() {
        assert!(!ALL.is_empty());
        let mut seen = std::collections::BTreeSet::new();
        for code in ALL {
            assert!(!code.is_empty(), "empty code");
            assert!(
                code.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "not snake_case: {code}"
            );
            assert!(!code.starts_with('_'), "leading underscore: {code}");
            assert!(!code.ends_with('_'), "trailing underscore: {code}");
            assert!(seen.insert(*code), "duplicate code value: {code}");
        }
    }

    /// 基线录入错误的 `code()` 必须与词表一致。
    #[test]
    fn baseline_record_codes_match_the_registry() {
        let cases: [(BaselineRecordError, &str); 8] = [
            (
                BaselineRecordError::SourceInvalid(String::new()),
                BASELINE_SOURCE_INVALID,
            ),
            (
                BaselineRecordError::SourceUnavailable(String::new()),
                BASELINE_SOURCE_UNAVAILABLE,
            ),
            (
                BaselineRecordError::SigningKeyMissing(String::new()),
                BASELINE_SIGNING_KEY_MISSING,
            ),
            (
                BaselineRecordError::DigestMismatch(String::new()),
                BASELINE_SHA256_MISMATCH,
            ),
            (
                BaselineRecordError::ManifestInvalid(String::new()),
                BASELINE_MANIFEST_INVALID,
            ),
            (
                BaselineRecordError::ContentInvalid(String::new()),
                BASELINE_CONTENT_INVALID,
            ),
            (
                BaselineRecordError::SignatureInvalid(String::new()),
                BASELINE_SIGNATURE_INVALID,
            ),
            (
                BaselineRecordError::Store(String::new()),
                BASELINE_STORE_FAILED,
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(err.code(), expected);
        }
    }

    /// 知识库录入错误的 `code()` 必须与词表一致（词表是唯一来源，防两处漂移）。
    #[test]
    fn knowledge_record_codes_match_their_registry() {
        let cases: [(KnowledgeRecordError, &str); 7] = [
            (
                KnowledgeRecordError::SourceInvalid(String::new()),
                PACKAGE_SOURCE_INVALID,
            ),
            (
                KnowledgeRecordError::SourceUnavailable(String::new()),
                PACKAGE_SOURCE_UNAVAILABLE,
            ),
            (
                KnowledgeRecordError::DigestMismatch(String::new()),
                PACKAGE_SHA256_MISMATCH,
            ),
            (
                KnowledgeRecordError::ManifestInconsistent(String::new()),
                PACKAGE_MANIFEST_INCONSISTENT,
            ),
            (
                KnowledgeRecordError::ContentInvalid(String::new()),
                PACKAGE_CONTENT_INVALID,
            ),
            (
                KnowledgeRecordError::SignatureInvalid(String::new()),
                PACKAGE_SIGNATURE_INVALID,
            ),
            (
                KnowledgeRecordError::Store(String::new()),
                PACKAGE_STORE_FAILED,
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(err.code(), expected);
        }
    }
}
