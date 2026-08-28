CREATE TABLE status_list (
    list_id text PRIMARY KEY,
    profile_id text NOT NULL,
    run_id text NOT NULL,
    list_type text NOT NULL CHECK (list_type IN ('WIA_CLIENT_STATUS','KA_KEY_STORAGE_STATUS','PID_MDOC','PID_SD_JWT_VC','PROOF_OF_AGE_MDOC')),
    list_uri text NOT NULL UNIQUE,
    bits integer NOT NULL CHECK (bits IN (1,2)),
    assigned_count integer NOT NULL DEFAULT 0 CHECK (assigned_count BETWEEN 0 AND 9216),
    allocation_frozen boolean NOT NULL DEFAULT false,
    successor_list_id text UNIQUE,
    created_at timestamptz NOT NULL,
    FOREIGN KEY (successor_list_id) REFERENCES status_list(list_id)
);

CREATE TABLE status_index_allocation (
    list_id text NOT NULL REFERENCES status_list(list_id),
    status_index integer NOT NULL CHECK (status_index BETWEEN 0 AND 16383),
    index_state text NOT NULL CHECK (index_state IN ('RESERVED_DECOY','UNUSED_ALLOCATABLE','ASSIGNED')),
    status_value integer NOT NULL CHECK (status_value BETWEEN 0 AND 3),
    assigned_at timestamptz,
    PRIMARY KEY (list_id,status_index),
    CHECK ((index_state='ASSIGNED') = (assigned_at IS NOT NULL))
);

CREATE TABLE poa_association (
    profile_id text NOT NULL,
    run_id text NOT NULL,
    association_id text PRIMARY KEY,
    wia_status_uri text NOT NULL,
    wia_status_index integer NOT NULL CHECK (wia_status_index BETWEEN 0 AND 16383),
    wia_status_exp timestamptz NOT NULL,
    ka_status_uri text NOT NULL,
    ka_status_index integer NOT NULL CHECK (ka_status_index BETWEEN 0 AND 16383),
    ka_status_exp timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    last_upstream_check_at timestamptz NOT NULL,
    cascaded_at timestamptz,
    CHECK (expires_at >= created_at)
);

CREATE TABLE poa_status_reference (
    association_id text NOT NULL REFERENCES poa_association(association_id) ON DELETE CASCADE,
    credential_ordinal integer NOT NULL CHECK (credential_ordinal BETWEEN 0 AND 29),
    list_uri text NOT NULL,
    status_index integer NOT NULL CHECK (status_index BETWEEN 0 AND 16383),
    credential_valid_until timestamptz NOT NULL,
    status_value integer NOT NULL CHECK (status_value IN (0,1)),
    PRIMARY KEY (association_id,credential_ordinal),
    UNIQUE (association_id,list_uri,status_index)
);

CREATE TABLE status_outbox (
    outbox_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_type text NOT NULL,
    aggregate_id text NOT NULL,
    payload text NOT NULL,
    created_at timestamptz NOT NULL,
    published_at timestamptz
);

CREATE TABLE pair_snapshot_head (
    profile_id text NOT NULL,
    run_id text NOT NULL,
    sequence bigint NOT NULL CHECK (sequence >= 0),
    previous_digest text NOT NULL CHECK (previous_digest ~ '^[0-9a-f]{64}$'),
    compact_jws_sha256 text NOT NULL CHECK (compact_jws_sha256 ~ '^[0-9a-f]{64}$'),
    exact_compact_jws bytea NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (profile_id,run_id,sequence)
);

CREATE TABLE final_status_publication (
    profile_id text NOT NULL,
    run_id text NOT NULL,
    list_uri text NOT NULL,
    list_type text NOT NULL CHECK (list_type IN ('WIA_CLIENT_STATUS','KA_KEY_STORAGE_STATUS','PID_MDOC','PID_SD_JWT_VC','PROOF_OF_AGE_MDOC')),
    pid_status_epoch bigint CHECK (pid_status_epoch IS NULL OR pid_status_epoch >= 0),
    exact_compact_jws bytea NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (profile_id,run_id,list_uri),
    CHECK ((list_type IN ('PID_MDOC','PID_SD_JWT_VC')) = (pid_status_epoch IS NOT NULL)),
    CHECK (expires_at > issued_at)
);

CREATE TABLE final_pid_snapshot (
    profile_id text NOT NULL,
    run_id text NOT NULL,
    epoch bigint NOT NULL CHECK (epoch >= 0),
    previous_digest text NOT NULL CHECK (previous_digest ~ '^[0-9a-f]{64}$'),
    exact_compact_jws bytea NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (profile_id,run_id),
    CHECK (expires_at > issued_at)
);

CREATE TABLE crl_publication (
    document_type text NOT NULL,
    run_id text NOT NULL,
    crl_number bigint NOT NULL CHECK (crl_number >= 0),
    this_update timestamptz NOT NULL,
    next_update timestamptz NOT NULL,
    exact_der bytea NOT NULL,
    PRIMARY KEY (document_type,run_id,crl_number),
    CHECK (next_update > this_update)
);

CREATE TABLE dpop_replay (
    jti_digest text PRIMARY KEY CHECK (jti_digest ~ '^[0-9a-f]{64}$'),
    binding_digest text NOT NULL CHECK (binding_digest ~ '^[0-9a-f]{64}$'),
    expires_at timestamptz NOT NULL
);

CREATE INDEX poa_association_due_idx ON poa_association(last_upstream_check_at) WHERE cascaded_at IS NULL;
CREATE INDEX status_outbox_unpublished_idx ON status_outbox(outbox_id) WHERE published_at IS NULL;
