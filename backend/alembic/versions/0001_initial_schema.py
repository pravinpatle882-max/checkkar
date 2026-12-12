"""Initial PostgreSQL & SQLite compatible schema for CyberShield AI.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-12 00:00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("hashed_password", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False, server_default="analyst"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("email_verified", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("failed_login_attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_users_id", "users", ["id"])
    op.create_index("ix_users_username", "users", ["username"], unique=True)
    op.create_index("ix_users_email", "users", ["email"], unique=True)

    op.create_table(
        "refresh_tokens",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("token_hash", sa.String(length=128), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_refresh_tokens_id", "refresh_tokens", ["id"])
    op.create_index("ix_refresh_tokens_user_id", "refresh_tokens", ["user_id"])
    op.create_index("ix_refresh_tokens_token_hash", "refresh_tokens", ["token_hash"], unique=True)

    op.create_table(
        "auth_tokens",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("token_hash", sa.String(length=128), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_auth_tokens_id", "auth_tokens", ["id"])
    op.create_index("ix_auth_tokens_user_id", "auth_tokens", ["user_id"])
    op.create_index("ix_auth_tokens_purpose", "auth_tokens", ["purpose"])
    op.create_index("ix_auth_tokens_token_hash", "auth_tokens", ["token_hash"], unique=True)

    op.create_table(
        "url_scan_logs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner_user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=True),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("label", sa.String(length=32), nullable=False),
        sa.Column("risk_percentage", sa.Float(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="low"),
        sa.Column("user_id", sa.String(length=128), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("top_contributions_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_url_scan_logs_id", "url_scan_logs", ["id"])
    op.create_index("ix_url_scan_logs_owner_user_id", "url_scan_logs", ["owner_user_id"])
    op.create_index("ix_url_scan_logs_user_id", "url_scan_logs", ["user_id"])
    op.create_index("ix_url_scan_logs_source_ip", "url_scan_logs", ["source_ip"])

    op.create_table(
        "login_analysis_logs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner_user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=True),
        sa.Column("hour_of_day", sa.Integer(), nullable=False),
        sa.Column("failed_attempts_10m", sa.Integer(), nullable=False),
        sa.Column("new_device", sa.Boolean(), nullable=False),
        sa.Column("new_country", sa.Boolean(), nullable=False),
        sa.Column("distance_from_usual_km", sa.Float(), nullable=False),
        sa.Column("login_frequency", sa.Float(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("anomaly_flag", sa.Boolean(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="low"),
        sa.Column("user_id", sa.String(length=128), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("reasons_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_login_analysis_logs_id", "login_analysis_logs", ["id"])
    op.create_index("ix_login_analysis_logs_owner_user_id", "login_analysis_logs", ["owner_user_id"])
    op.create_index("ix_login_analysis_logs_user_id", "login_analysis_logs", ["user_id"])
    op.create_index("ix_login_analysis_logs_source_ip", "login_analysis_logs", ["source_ip"])

    op.create_table(
        "network_analysis_logs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner_user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=True),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("total_rows", sa.Integer(), nullable=False),
        sa.Column("malicious_rows", sa.Integer(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="low"),
        sa.Column("user_id", sa.String(length=128), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("flagged_source_ips_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("summary_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_network_analysis_logs_id", "network_analysis_logs", ["id"])
    op.create_index("ix_network_analysis_logs_owner_user_id", "network_analysis_logs", ["owner_user_id"])
    op.create_index("ix_network_analysis_logs_user_id", "network_analysis_logs", ["user_id"])
    op.create_index("ix_network_analysis_logs_source_ip", "network_analysis_logs", ["source_ip"])

    op.create_table(
        "correlated_incidents",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner_user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=True),
        sa.Column("correlation_key", sa.String(length=160), nullable=False),
        sa.Column("user_id", sa.String(length=128), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("involved_events_json", sa.Text(), nullable=False),
        sa.Column("timeline_json", sa.Text(), nullable=False),
        sa.Column("score_breakdown_json", sa.Text(), nullable=False),
        sa.Column("combined_score", sa.Float(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_correlated_incidents_id", "correlated_incidents", ["id"])
    op.create_index("ix_correlated_incidents_owner_user_id", "correlated_incidents", ["owner_user_id"])
    op.create_index("ix_correlated_incidents_correlation_key", "correlated_incidents", ["correlation_key"], unique=True)
    op.create_index("ix_correlated_incidents_user_id", "correlated_incidents", ["user_id"])
    op.create_index("ix_correlated_incidents_source_ip", "correlated_incidents", ["source_ip"])

    op.create_table(
        "incident_reports",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner_user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=True),
        sa.Column("incident_id", sa.Integer(), sa.ForeignKey("correlated_incidents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence_json", sa.Text(), nullable=False),
        sa.Column("ml_scores_json", sa.Text(), nullable=False),
        sa.Column("ai_explanation_json", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("recommended_actions_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_incident_reports_id", "incident_reports", ["id"])
    op.create_index("ix_incident_reports_owner_user_id", "incident_reports", ["owner_user_id"])
    op.create_index("ix_incident_reports_incident_id", "incident_reports", ["incident_id"])

    op.create_table(
        "domain_intel_cache",
        sa.Column("domain", sa.String(length=255), primary_key=True),
        sa.Column("domain_age_days", sa.Integer(), nullable=True),
        sa.Column("registered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("earliest_cert_days", sa.Integer(), nullable=True),
        sa.Column("crt_checked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("rdap_checked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_domain_intel_cache_domain", "domain_intel_cache", ["domain"])

    op.create_table(
        "scan_feedback",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner_user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=True),
        sa.Column("scan_id", sa.Integer(), sa.ForeignKey("url_scan_logs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_says", sa.String(length=16), nullable=False),
        sa.Column("comment", sa.Text(), nullable=True),
        sa.Column("submitted_by", sa.String(length=64), nullable=True),
        sa.Column("reviewed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("reviewed_by", sa.String(length=64), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_scan_feedback_id", "scan_feedback", ["id"])
    op.create_index("ix_scan_feedback_owner_user_id", "scan_feedback", ["owner_user_id"])
    op.create_index("ix_scan_feedback_scan_id", "scan_feedback", ["scan_id"])


def downgrade() -> None:
    op.drop_table("scan_feedback")
    op.drop_table("domain_intel_cache")
    op.drop_table("incident_reports")
    op.drop_table("correlated_incidents")
    op.drop_table("network_analysis_logs")
    op.drop_table("login_analysis_logs")
    op.drop_table("url_scan_logs")
    op.drop_table("auth_tokens")
    op.drop_table("refresh_tokens")
    op.drop_table("users")
