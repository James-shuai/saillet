CREATE TABLE clusters (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    runtime_kind TEXT NOT NULL CHECK(runtime_kind IN ('docker','kubernetes')),
    distribution TEXT NOT NULL CHECK(distribution IN ('k3s','upstream','other')),
    provisioning_mode TEXT NOT NULL CHECK(provisioning_mode IN ('managed','imported')),
    topology TEXT NOT NULL DEFAULT 'single',
    api_endpoint TEXT NOT NULL DEFAULT '',
    kubeconfig_key_version TEXT NOT NULL DEFAULT '',
    kubeconfig_nonce BYTEA,
    kubeconfig_ciphertext BYTEA,
    status TEXT NOT NULL CHECK(status IN ('planned','preflight','installing','ready','degraded','failed','imported')),
    install_stage TEXT NOT NULL DEFAULT 'planned',
    revision BIGINT NOT NULL CHECK(revision>0),
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE(name)
);

CREATE INDEX idx_clusters_project ON clusters(project_id, id);

CREATE TABLE cluster_capabilities (
    cluster_id TEXT PRIMARY KEY REFERENCES clusters(id),
    k8s_version TEXT NOT NULL DEFAULT '',
    cni TEXT NOT NULL DEFAULT '',
    ingress TEXT NOT NULL DEFAULT '',
    storage_class TEXT NOT NULL DEFAULT '',
    host_metrics_available BOOLEAN NOT NULL DEFAULT FALSE,
    exec_supported BOOLEAN NOT NULL DEFAULT FALSE,
    detected_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE cluster_nodes (
    id TEXT PRIMARY KEY,
    cluster_id TEXT NOT NULL REFERENCES clusters(id),
    name TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('docker_host','control_plane','worker','single')),
    architecture TEXT NOT NULL,
    os TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','active','suspect','offline','cordoned','draining','revoked')),
    pubkey_fingerprint TEXT NOT NULL DEFAULT '',
    certificate_serial TEXT NOT NULL DEFAULT '',
    certificate_expires_at TIMESTAMPTZ,
    last_heartbeat_at TIMESTAMPTZ,
    last_cpu_percent DOUBLE PRECISION,
    last_memory_used_bytes BIGINT,
    last_disk_used_bytes BIGINT,
    last_memory_total_bytes BIGINT,
    last_disk_total_bytes BIGINT,
    last_memory_percent DOUBLE PRECISION,
    last_disk_percent DOUBLE PRECISION,
    labels_json TEXT NOT NULL DEFAULT '{}',
    taints_json TEXT NOT NULL DEFAULT '[]',
    revision BIGINT NOT NULL DEFAULT 1 CHECK(revision>0),
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE(cluster_id, name)
);

CREATE INDEX idx_cluster_nodes_cluster ON cluster_nodes(cluster_id, id);

CREATE TABLE node_enrollments (
    id TEXT PRIMARY KEY,
    cluster_id TEXT NOT NULL REFERENCES clusters(id),
    node_id TEXT NOT NULL REFERENCES cluster_nodes(id),
    purpose TEXT NOT NULL CHECK(purpose IN ('bootstrap','recover')),
    token_hash TEXT NOT NULL UNIQUE,
    pubkey_fingerprint TEXT NOT NULL DEFAULT '',
    csr_hash TEXT NOT NULL DEFAULT '',
    certificate_serial TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_node_enrollments_node ON node_enrollments(node_id, created_at);

CREATE TABLE node_certificates (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES cluster_nodes(id),
    serial TEXT NOT NULL UNIQUE,
    pubkey_fingerprint TEXT NOT NULL,
    certificate_pem TEXT NOT NULL DEFAULT '',
    csr_hash TEXT NOT NULL DEFAULT '',
    previous_serial TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK(status IN ('pending','active','superseded','revoked')),
    operation_id TEXT NOT NULL DEFAULT '',
    not_before TIMESTAMPTZ NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    overlap_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    confirmed_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX idx_node_certificates_node ON node_certificates(node_id, created_at);

CREATE TABLE node_commands (
    id TEXT PRIMARY KEY,
    cluster_id TEXT NOT NULL REFERENCES clusters(id),
    node_id TEXT NOT NULL REFERENCES cluster_nodes(id),
    action TEXT NOT NULL CHECK(action IN ('cordon','drain','label','taint','rotate_cert','docker_apply','docker_stop','install_stage')),
    project_id TEXT NOT NULL DEFAULT '',
    environment_id TEXT NOT NULL DEFAULT '',
    generation BIGINT NOT NULL DEFAULT 1 CHECK(generation>0),
    idempotency_key TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','dispatched','succeeded','failed','unknown')),
    evidence_ref TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL REFERENCES users(id),
    deadline_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE(node_id, idempotency_key)
);

CREATE INDEX idx_node_commands_node_status ON node_commands(node_id, status, created_at);

CREATE TABLE docker_resources (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES cluster_nodes(id),
    project_id TEXT NOT NULL REFERENCES projects(id),
    team_id TEXT NOT NULL REFERENCES teams(id),
    environment_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL CHECK(kind IN ('container','volume','network')),
    logical_name TEXT NOT NULL,
    physical_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK(status IN ('planned','running','stopped','removed')),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE(node_id, kind, logical_name)
);

CREATE INDEX idx_docker_resources_node_project ON docker_resources(node_id, project_id, kind);

CREATE TABLE docker_mount_grants (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES cluster_nodes(id),
    project_id TEXT NOT NULL REFERENCES projects(id),
    host_path TEXT NOT NULL,
    read_only BOOLEAN NOT NULL DEFAULT TRUE,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE(node_id, project_id, host_path)
);

CREATE TABLE docker_port_allocations (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES cluster_nodes(id),
    project_id TEXT NOT NULL REFERENCES projects(id),
    protocol TEXT NOT NULL CHECK(protocol IN ('tcp','udp')),
    host_ip TEXT NOT NULL DEFAULT '0.0.0.0',
    host_port INTEGER NOT NULL CHECK(host_port>=1 AND host_port<=65535),
    resource_id TEXT NOT NULL REFERENCES docker_resources(id),
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE(node_id, protocol, host_ip, host_port)
);

CREATE TABLE metric_samples (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES cluster_nodes(id),
    sequence BIGINT NOT NULL,
    sampled_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL,
    cpu_percent DOUBLE PRECISION,
    memory_used_bytes BIGINT,
    disk_used_bytes BIGINT,
    memory_total_bytes BIGINT,
    disk_total_bytes BIGINT,
    memory_percent DOUBLE PRECISION,
    disk_percent DOUBLE PRECISION,
    network_rx_bytes BIGINT,
    network_tx_bytes BIGINT,
    container_count INTEGER,
    UNIQUE(node_id, sequence)
);

CREATE INDEX idx_metric_samples_node_time ON metric_samples(node_id, sampled_at, sequence);

CREATE TABLE alert_rules (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    metric TEXT NOT NULL CHECK(metric IN ('node_offline','cpu_percent','memory_percent','disk_percent','release_failed','scan_failed')),
    threshold DOUBLE PRECISION NOT NULL,
    duration_seconds INTEGER NOT NULL CHECK(duration_seconds>=0),
    severity TEXT NOT NULL CHECK(severity IN ('warning','critical')),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE alert_events (
    id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL REFERENCES alert_rules(id),
    node_id TEXT NOT NULL DEFAULT '',
    project_id TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK(status IN ('firing','resolved','suppressed')),
    message TEXT NOT NULL,
    fired_at TIMESTAMPTZ NOT NULL,
    resolved_at TIMESTAMPTZ
);

CREATE INDEX idx_alert_events_status ON alert_events(status, fired_at);

CREATE TABLE registry_robots (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id),
    environment_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    username TEXT NOT NULL UNIQUE,
    secret_hash TEXT NOT NULL,
    previous_secret_hash TEXT NOT NULL DEFAULT '',
    previous_valid_until TIMESTAMPTZ,
    scopes TEXT NOT NULL DEFAULT 'pull',
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE(project_id, name)
);

CREATE INDEX idx_registry_robots_project ON registry_robots(project_id, id);
