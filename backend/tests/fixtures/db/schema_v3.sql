CREATE TABLE settings (
	"key" VARCHAR NOT NULL, 
	value_json VARCHAR NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY ("key")
);
CREATE TABLE uploads (
	id VARCHAR NOT NULL, 
	display_name VARCHAR NOT NULL, 
	size_bytes INTEGER NOT NULL, 
	sha256 VARCHAR NOT NULL, 
	kind VARCHAR NOT NULL, 
	status VARCHAR NOT NULL, 
	reject_reason VARCHAR, 
	entry_count INTEGER NOT NULL, 
	declared_bytes INTEGER NOT NULL, 
	skipped_json VARCHAR NOT NULL, 
	stored_path VARCHAR, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id)
);
CREATE TABLE projects (
	id VARCHAR NOT NULL, 
	name VARCHAR COLLATE "NOCASE" NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (name)
);
CREATE TABLE project_aliases (
	alias_name VARCHAR COLLATE "NOCASE" NOT NULL, 
	project_id VARCHAR NOT NULL, 
	PRIMARY KEY (alias_name), 
	FOREIGN KEY(project_id) REFERENCES projects (id)
);
CREATE TABLE scans (
	id VARCHAR NOT NULL, 
	upload_id VARCHAR, 
	mode VARCHAR NOT NULL, 
	categories_json VARCHAR NOT NULL, 
	status VARCHAR NOT NULL, 
	phase VARCHAR NOT NULL, 
	progress_pct INTEGER NOT NULL, 
	workspace_path VARCHAR, 
	model_tag VARCHAR, 
	capabilities_json VARCHAR NOT NULL, 
	routes_json VARCHAR NOT NULL, 
	ai_stats_json VARCHAR NOT NULL, 
	network_json VARCHAR NOT NULL, 
	summary_json VARCHAR NOT NULL, 
	error_text VARCHAR, 
	created_at DATETIME NOT NULL, 
	started_at DATETIME, 
	finished_at DATETIME, 
	project_id VARCHAR, 
	diagnostics_json VARCHAR DEFAULT '{}' NOT NULL, 
	ai_options_json VARCHAR DEFAULT '{"triage": false, "review": false}' NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(upload_id) REFERENCES uploads (id) ON DELETE SET NULL, 
	FOREIGN KEY(project_id) REFERENCES projects (id)
);
CREATE INDEX ix_scans_project_id ON scans (project_id);
CREATE TABLE scan_files (
	id INTEGER NOT NULL, 
	scan_id VARCHAR NOT NULL, 
	rel_path VARCHAR NOT NULL, 
	language VARCHAR, 
	framework_hints VARCHAR NOT NULL, 
	size_bytes INTEGER NOT NULL, 
	line_count INTEGER NOT NULL, 
	skipped_reason VARCHAR, 
	PRIMARY KEY (id), 
	FOREIGN KEY(scan_id) REFERENCES scans (id) ON DELETE CASCADE
);
CREATE INDEX ix_scan_files_scan_id ON scan_files (scan_id);
CREATE TABLE findings (
	id INTEGER NOT NULL, 
	scan_id VARCHAR NOT NULL, 
	fingerprint VARCHAR NOT NULL, 
	category VARCHAR NOT NULL, 
	title VARCHAR NOT NULL, 
	severity VARCHAR NOT NULL, 
	severity_static VARCHAR, 
	severity_ai VARCHAR, 
	confidence VARCHAR NOT NULL, 
	cwe VARCHAR, 
	owasp VARCHAR, 
	file VARCHAR, 
	line_start INTEGER, 
	line_end INTEGER, 
	snippet VARCHAR NOT NULL, 
	context_json VARCHAR NOT NULL, 
	evidence_json VARCHAR NOT NULL, 
	remediation VARCHAR NOT NULL, 
	source_tool VARCHAR NOT NULL, 
	rule_id VARCHAR NOT NULL, 
	ai_verdict VARCHAR, 
	ai_json VARCHAR, 
	grounded BOOLEAN, 
	status VARCHAR NOT NULL, 
	note VARCHAR, 
	created_at DATETIME NOT NULL, 
	status_changed_at DATETIME, 
	resolved_at DATETIME, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_findings_scan_fingerprint UNIQUE (scan_id, fingerprint), 
	FOREIGN KEY(scan_id) REFERENCES scans (id) ON DELETE CASCADE
);
CREATE INDEX ix_findings_scan_id ON findings (scan_id);
CREATE INDEX ix_findings_scan_cat ON findings (scan_id, category);
CREATE INDEX ix_findings_scan_sev ON findings (scan_id, severity);
CREATE TABLE scan_events (
	id INTEGER NOT NULL, 
	scan_id VARCHAR NOT NULL, 
	ts DATETIME NOT NULL, 
	phase VARCHAR NOT NULL, 
	level VARCHAR NOT NULL, 
	message VARCHAR NOT NULL, 
	progress_pct INTEGER, 
	type VARCHAR, 
	finding_id INTEGER, 
	severity VARCHAR, 
	file VARCHAR, 
	line INTEGER, 
	PRIMARY KEY (id), 
	FOREIGN KEY(scan_id) REFERENCES scans (id) ON DELETE CASCADE
);
CREATE INDEX ix_scan_events_scan_id ON scan_events (scan_id);
CREATE INDEX ix_scan_events_scan_type_id ON scan_events (scan_id, type, id);
CREATE TABLE ai_runs (
	id INTEGER NOT NULL, 
	scan_id VARCHAR NOT NULL, 
	"trigger" VARCHAR NOT NULL, 
	status VARCHAR NOT NULL, 
	reason VARCHAR, 
	phase VARCHAR, 
	requested_json VARCHAR NOT NULL, 
	force BOOLEAN NOT NULL, 
	model VARCHAR, 
	model_digest VARCHAR, 
	ollama_version VARCHAR, 
	budget_s INTEGER NOT NULL, 
	used_s DOUBLE NOT NULL, 
	eta_s INTEGER, 
	gen_tok_s DOUBLE, 
	prefill_tok_s DOUBLE, 
	tokens_prompt INTEGER NOT NULL, 
	tokens_eval INTEGER NOT NULL, 
	calls_ok INTEGER NOT NULL, 
	calls_failed INTEGER NOT NULL, 
	counts_json VARCHAR NOT NULL, 
	error_text VARCHAR, 
	created_at DATETIME NOT NULL, 
	started_at DATETIME, 
	finished_at DATETIME, 
	PRIMARY KEY (id), 
	FOREIGN KEY(scan_id) REFERENCES scans (id) ON DELETE CASCADE
);
CREATE INDEX ix_ai_runs_scan ON ai_runs (scan_id, id);
CREATE TABLE finding_ai (
	finding_id INTEGER NOT NULL, 
	scan_id VARCHAR NOT NULL, 
	run_id INTEGER, 
	verdict VARCHAR, 
	confidence VARCHAR, 
	verdict_reason VARCHAR, 
	explanation VARCHAR, 
	fix VARCHAR, 
	severity_from VARCHAR, 
	severity_to VARCHAR, 
	severity_reason VARCHAR, 
	grounding VARCHAR NOT NULL, 
	model VARCHAR NOT NULL, 
	model_digest VARCHAR NOT NULL, 
	triage_prompt_version VARCHAR, 
	review_prompt_version VARCHAR, 
	triage_input_sha VARCHAR, 
	review_input_sha VARCHAR, 
	carried_from_scan_id VARCHAR, 
	generated_at DATETIME NOT NULL, 
	PRIMARY KEY (finding_id), 
	FOREIGN KEY(finding_id) REFERENCES findings (id) ON DELETE CASCADE, 
	FOREIGN KEY(scan_id) REFERENCES scans (id) ON DELETE CASCADE, 
	FOREIGN KEY(run_id) REFERENCES ai_runs (id) ON DELETE SET NULL
);
CREATE INDEX ix_finding_ai_scan ON finding_ai (scan_id);
CREATE TABLE ai_calls (
	id INTEGER NOT NULL, 
	run_id INTEGER NOT NULL, 
	scan_id VARCHAR NOT NULL, 
	kind VARCHAR NOT NULL, 
	attempt INTEGER NOT NULL, 
	finding_ids_json VARCHAR NOT NULL, 
	file VARCHAR, 
	line_start INTEGER, 
	line_end INTEGER, 
	prompt_text VARCHAR NOT NULL, 
	response_text VARCHAR NOT NULL, 
	prompt_tokens INTEGER, 
	eval_tokens INTEGER, 
	duration_ms INTEGER, 
	done_reason VARCHAR, 
	outcome VARCHAR NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(run_id) REFERENCES ai_runs (id) ON DELETE CASCADE, 
	FOREIGN KEY(scan_id) REFERENCES scans (id) ON DELETE CASCADE
);
CREATE INDEX ix_ai_calls_scan ON ai_calls (scan_id);
CREATE INDEX ix_ai_calls_run ON ai_calls (run_id);
